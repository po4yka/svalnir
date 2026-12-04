//! The native calls of the scanner.
//!
//! Each `unsafe` block of the scanner is in this file. The scanner opens the
//! root one time by its path. It opens each other directory with `openat`
//! relative to the open parent directory, with `O_NOFOLLOW` and
//! `O_DIRECTORY`. It reads the entries of a directory in batches with
//! `getattrlistbulk` on the directory descriptor, or with `readdir`, and
//! measures an entry that a batch does not describe exactly with `fstatat`
//! and `AT_SYMLINK_NOFOLLOW` ([`DirectoryListing`]). No call below the root
//! resolves a path of more than one component, so a replaced path
//! component cannot redirect the scan.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{
    AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, IntoRawFd as _, OwnedFd, RawFd,
};
use std::ptr::NonNull;

use svalnir_core::file::DeviceNumber;

use super::model::EntryKind;

/// Reads the soft limit of open descriptors of the process
/// (`RLIMIT_NOFILE`). Returns `None` when the call fails.
pub(super) fn soft_descriptor_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` structure for a write, and the
    // call keeps no pointer after it returns.
    let status: libc::c_int = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
    (status == 0).then_some(limit.rlim_cur)
}

/// The `stat` fields that the scanner uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RawMetadata {
    /// The kind, from `st_mode`.
    pub(super) kind: EntryKind,
    /// `st_size`. The value can be negative; the caller validates it.
    pub(super) size: i64,
    /// `st_blocks`, in units of 512 bytes. The value can be negative; the
    /// caller validates it.
    pub(super) blocks: i64,
    /// `st_nlink`.
    pub(super) link_count: u64,
    /// `st_dev`. `None` when the number does not fit the device-number
    /// type.
    pub(super) device: Option<DeviceNumber>,
    /// `st_ino`.
    pub(super) inode: u64,
    /// Whether the object is a dataless placeholder (`SF_DATALESS`).
    pub(super) dataless: bool,
    /// Whether the file is compressed by the filesystem (`UF_COMPRESSED`).
    pub(super) compressed: bool,
    /// `st_uid`.
    pub(super) owner: u32,
    /// `st_mtime` and `st_mtime_nsec`. The caller validates the values.
    pub(super) modified: (i64, i64),
    /// `st_ctime` and `st_ctime_nsec`. The caller validates the values.
    pub(super) changed: (i64, i64),
    /// `st_atime` and `st_atime_nsec`: the last access. The caller
    /// validates the values. A separate reading: it is not a policy input.
    pub(super) accessed: (i64, i64),
}

/// `SF_DATALESS` of `<sys/stat.h>` in the macOS SDK. The `libc` crate does
/// not have this constant.
#[cfg(target_os = "macos")]
const SF_DATALESS: u32 = 0x4000_0000;

#[cfg(target_os = "macos")]
fn link_count(stat: &libc::stat) -> u64 {
    u64::from(stat.st_nlink)
}

#[cfg(not(target_os = "macos"))]
fn link_count(stat: &libc::stat) -> u64 {
    u64::try_from(stat.st_nlink).unwrap_or(u64::MAX)
}

#[cfg(target_os = "macos")]
fn file_flags(stat: &libc::stat) -> (bool, bool) {
    (
        stat.st_flags & SF_DATALESS != 0,
        stat.st_flags & libc::UF_COMPRESSED != 0,
    )
}

#[cfg(not(target_os = "macos"))]
fn file_flags(_stat: &libc::stat) -> (bool, bool) {
    (false, false)
}

fn metadata_from(stat: &libc::stat) -> RawMetadata {
    let kind: EntryKind = match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG => EntryKind::File,
        libc::S_IFDIR => EntryKind::Directory,
        libc::S_IFLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    let (dataless, compressed) = file_flags(stat);
    // `dev_t` is the 32-bit type of the device number on macOS.
    #[cfg(target_os = "macos")]
    let device: Option<DeviceNumber> = Some(DeviceNumber::new(stat.st_dev));
    #[cfg(not(target_os = "macos"))]
    let device: Option<DeviceNumber> = i32::try_from(stat.st_dev).ok().map(DeviceNumber::new);
    RawMetadata {
        kind,
        size: stat.st_size,
        blocks: stat.st_blocks,
        link_count: link_count(stat),
        device,
        inode: stat.st_ino,
        dataless,
        compressed,
        owner: stat.st_uid,
        modified: (stat.st_mtime, stat.st_mtime_nsec),
        changed: (stat.st_ctime, stat.st_ctime_nsec),
        accessed: (stat.st_atime, stat.st_atime_nsec),
    }
}

const DIRECTORY_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;

fn owned_descriptor(descriptor: libc::c_int) -> io::Result<OwnedFd> {
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `descriptor` is not negative, so the `open` or `openat` call
    // that returned it succeeded. The descriptor is open and no other owner
    // has it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// Opens the root directory by its path. The operating system resolves the
/// path, which includes a symbolic link in it.
pub(super) fn open_root(path: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `path` is a NUL-terminated string that lives for the call.
    // The flags have no `O_CREAT`, so the call needs no mode argument.
    let descriptor: libc::c_int = unsafe { libc::open(path.as_ptr(), DIRECTORY_FLAGS) };
    owned_descriptor(descriptor)
}

/// Opens the directory `name` in the open directory `parent`. The call
/// fails when `name` is a symbolic link or is not a directory.
pub(super) fn open_child(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `parent` is an open descriptor for the call, and `name` is a
    // NUL-terminated string that lives for the call. The flags have no
    // `O_CREAT`, so the call needs no mode argument.
    let descriptor: libc::c_int = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            DIRECTORY_FLAGS | libc::O_NOFOLLOW,
        )
    };
    owned_descriptor(descriptor)
}

fn metadata_after(status: libc::c_int, buffer: MaybeUninit<libc::stat>) -> io::Result<RawMetadata> {
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer was made with `zeroed`, and each field of `stat`
    // is an integer, for which zero is a valid value. The successful call
    // then wrote the structure.
    let stat: libc::stat = unsafe { buffer.assume_init() };
    Ok(metadata_from(&stat))
}

/// Measures the open object `descriptor` with `fstat`.
pub(super) fn stat_descriptor(descriptor: BorrowedFd<'_>) -> io::Result<RawMetadata> {
    let mut buffer: MaybeUninit<libc::stat> = MaybeUninit::zeroed();
    // SAFETY: `descriptor` is open for the call, and `buffer` is valid for
    // a write of one `stat` structure.
    let status: libc::c_int = unsafe { libc::fstat(descriptor.as_raw_fd(), buffer.as_mut_ptr()) };
    metadata_after(status, buffer)
}

/// Measures the entry `name` of the open directory `parent`. The call does
/// not follow a symbolic link.
pub(super) fn stat_child(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<RawMetadata> {
    let mut buffer: MaybeUninit<libc::stat> = MaybeUninit::zeroed();
    // SAFETY: `parent` is open for the call, `name` is a NUL-terminated
    // string that lives for the call, and `buffer` is valid for a write of
    // one `stat` structure.
    let status: libc::c_int = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            buffer.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    metadata_after(status, buffer)
}

/// The filesystem type name and the mount point of an open object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FilesystemEvidence {
    /// `f_fstypename`.
    pub(super) type_name: Vec<u8>,
    /// `f_mntonname`.
    pub(super) mount_point: Vec<u8>,
}

#[cfg(target_os = "macos")]
fn text_field(field: &[libc::c_char]) -> Vec<u8> {
    field
        .iter()
        .take_while(|character| **character != 0)
        .map(|character| u8::from_ne_bytes(character.to_ne_bytes()))
        .collect()
}

/// Reads the filesystem evidence of the open object `descriptor` with
/// `fstatfs`.
#[cfg(target_os = "macos")]
pub(super) fn filesystem_evidence(descriptor: BorrowedFd<'_>) -> io::Result<FilesystemEvidence> {
    let mut buffer: MaybeUninit<libc::statfs> = MaybeUninit::zeroed();
    // SAFETY: `descriptor` is open for the call, and `buffer` is valid for
    // a write of one `statfs` structure.
    let status: libc::c_int = unsafe { libc::fstatfs(descriptor.as_raw_fd(), buffer.as_mut_ptr()) };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer was made with `zeroed`, and each field of `statfs`
    // is an integer or an array of integers, for which zero is a valid
    // value. The successful call then wrote the structure.
    let filled: libc::statfs = unsafe { buffer.assume_init() };
    Ok(FilesystemEvidence {
        type_name: text_field(&filled.f_fstypename),
        mount_point: text_field(&filled.f_mntonname),
    })
}

/// This system has no filesystem type name and mount point in `statfs`.
#[cfg(not(target_os = "macos"))]
pub(super) fn filesystem_evidence(_descriptor: BorrowedFd<'_>) -> io::Result<FilesystemEvidence> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn clear_errno() {
    // SAFETY: the call has no precondition. It returns the address of the
    // `errno` of the calling thread.
    #[cfg(target_os = "macos")]
    let location: *mut libc::c_int = unsafe { libc::__error() };
    // SAFETY: the call has no precondition. It returns the address of the
    // `errno` of the calling thread.
    #[cfg(not(target_os = "macos"))]
    let location: *mut libc::c_int = unsafe { libc::__errno_location() };
    // SAFETY: `location` is the address of the `errno` of this thread. It
    // is valid for a write while the thread runs, and no reference to it
    // exists.
    unsafe { *location = 0 };
}

/// An open directory stream. The stream owns its file descriptor.
#[derive(Debug)]
pub(super) struct DirStream {
    /// The stream from `fdopendir`. `closedir` in `Drop` releases it.
    stream: NonNull<libc::DIR>,
    /// The descriptor that `fdopendir` received. The stream owns it.
    descriptor: RawFd,
}

impl DirStream {
    /// Makes a stream from an open directory. The stream takes the
    /// descriptor.
    pub(super) fn from_descriptor(descriptor: OwnedFd) -> io::Result<Self> {
        let raw: RawFd = descriptor.into_raw_fd();
        // SAFETY: `raw` is an open descriptor that this function owns. On
        // success the stream owns it.
        let stream: *mut libc::DIR = unsafe { libc::fdopendir(raw) };
        if let Some(stream) = NonNull::new(stream) {
            return Ok(Self {
                stream,
                descriptor: raw,
            });
        }
        let error: io::Error = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so it did not take `raw`. The
        // descriptor is open and this function is its only owner.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        Err(error)
    }

    /// The descriptor of the directory, for `openat` and `fstatat`.
    pub(super) fn descriptor(&self) -> BorrowedFd<'_> {
        // SAFETY: the stream owns `descriptor` and closes it only in
        // `Drop`. The borrow cannot outlive `self`.
        unsafe { BorrowedFd::borrow_raw(self.descriptor) }
    }

    /// Reads the next name into `name`, with its NUL terminator. The names
    /// `.` and `..` are not given. Returns `false` at the end of the
    /// directory.
    pub(super) fn next_name(&mut self, name: &mut Vec<u8>) -> io::Result<bool> {
        loop {
            // `readdir` returns a null pointer at the end and on an error.
            // Only `errno` tells the two apart.
            clear_errno();
            // SAFETY: `stream` is an open stream that only `self` uses, and
            // `&mut self` excludes a second call at the same time.
            let entry: *mut libc::dirent = unsafe { libc::readdir(self.stream.as_ptr()) };
            let Some(entry) = NonNull::new(entry) else {
                let error: io::Error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    None | Some(0) => Ok(false),
                    Some(_) => Err(error),
                };
            };
            // SAFETY: `entry` is a `dirent` record of the stream. The
            // expression takes the address of its name field and makes no
            // reference, because the record can be shorter than the
            // declared structure.
            let name_field: *const libc::c_char =
                unsafe { (&raw const (*entry.as_ptr()).d_name).cast() };
            // SAFETY: the operating system ends `d_name` with a NUL byte in
            // the record. The record is valid until the next `readdir` or
            // `closedir` on the stream, and neither occurs while `text` is
            // in use.
            let text: &CStr = unsafe { CStr::from_ptr(name_field) };
            let bytes: &[u8] = text.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            name.clear();
            name.extend_from_slice(text.to_bytes_with_nul());
            return Ok(true);
        }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `stream` is an open stream from `fdopendir`, and this is
        // the only `closedir` call for it. The call also closes the
        // descriptor. A failure leaves nothing to release.
        let _status: libc::c_int = unsafe { libc::closedir(self.stream.as_ptr()) };
    }
}

/// `IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES` of `<sys/resource.h>`.
#[cfg(target_os = "macos")]
const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: libc::c_int = 3;
/// `IOPOL_SCOPE_THREAD` of `<sys/resource.h>`.
#[cfg(target_os = "macos")]
const IOPOL_SCOPE_THREAD: libc::c_int = 1;
/// `IOPOL_MATERIALIZE_DATALESS_FILES_OFF` of `<sys/resource.h>`.
#[cfg(target_os = "macos")]
const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: libc::c_int = 1;

// The `libc` crate does not declare these two functions of
// `<sys/resource.h>` in the macOS SDK:
// `int getiopolicy_np(int iotype, int scope)` and
// `int setiopolicy_np(int iotype, int scope, int policy)`.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn getiopolicy_np(iotype: libc::c_int, scope: libc::c_int) -> libc::c_int;
    fn setiopolicy_np(iotype: libc::c_int, scope: libc::c_int, policy: libc::c_int) -> libc::c_int;
}

/// `IOPOL_TYPE_DISK` of `<sys/resource.h>`.
#[cfg(target_os = "macos")]
const IOPOL_TYPE_DISK: libc::c_int = 0;
/// `IOPOL_UTILITY` of `<sys/resource.h>`.
#[cfg(target_os = "macos")]
const IOPOL_UTILITY: libc::c_int = 4;

/// Sets the disk I/O of the calling thread to the utility tier, for the
/// whole life of the thread: a long background walk of the agent, for
/// example a rule discovery, then gives way to the I/O of the applications
/// of the user. The agent itself runs with the `Standard` process type, so
/// that it is not throttled as a whole while it responds to pressure.
/// Returns `false` when the system refused the change; the walk then runs
/// at the default tier.
#[cfg(target_os = "macos")]
pub(crate) fn utility_disk_io_for_this_thread() -> bool {
    // SAFETY: the call takes integers only and changes the policy of the
    // calling thread. It returns 0 on success.
    unsafe { setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_UTILITY) == 0 }
}

/// This system has no such policy.
#[cfg(not(target_os = "macos"))]
pub(crate) const fn utility_disk_io_for_this_thread() -> bool {
    false
}

/// Sets the calling thread to not materialize dataless objects, and puts
/// the earlier policy back in `Drop`.
///
/// While the guard lives, a call of this thread that needs the content of a
/// cloud placeholder fails with `EDEADLK` and starts no download. The
/// scanner also examines `SF_DATALESS` before it opens a directory; the
/// guard closes the interval between that measurement and the open.
///
/// The guard is not `Send`: the policy belongs to the thread that made it.
#[derive(Debug)]
pub(crate) struct MaterializationOff {
    /// The policy to put back. `None` when the policy was not changed.
    #[cfg(target_os = "macos")]
    earlier: Option<libc::c_int>,
    not_send: std::marker::PhantomData<*const ()>,
}

impl MaterializationOff {
    /// Changes the policy of the calling thread. When the system refuses
    /// the change, the guard does nothing and the scan continues with the
    /// `SF_DATALESS` examination only.
    #[cfg(target_os = "macos")]
    pub(crate) fn for_this_thread() -> Self {
        // SAFETY: the call takes integers only and reads the policy of the
        // calling thread. It returns -1 on failure.
        let earlier: libc::c_int = unsafe {
            getiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_THREAD,
            )
        };
        let changed: bool = earlier >= 0 && {
            // SAFETY: the call takes integers only and changes the policy
            // of the calling thread. It returns 0 on success.
            let status: libc::c_int = unsafe {
                setiopolicy_np(
                    IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                    IOPOL_SCOPE_THREAD,
                    IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
                )
            };
            status == 0
        };
        Self {
            earlier: changed.then_some(earlier),
            not_send: std::marker::PhantomData,
        }
    }

    /// This system has no such policy.
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn for_this_thread() -> Self {
        Self {
            not_send: std::marker::PhantomData,
        }
    }
}

impl Drop for MaterializationOff {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(earlier) = self.earlier {
            // SAFETY: the call takes integers only and puts back the policy
            // that `getiopolicy_np` gave for this thread. The guard is not
            // `Send`, so this is the thread that made it. A failure leaves
            // the stricter policy, which loses no data.
            let _status: libc::c_int = unsafe {
                setiopolicy_np(
                    IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                    IOPOL_SCOPE_THREAD,
                    earlier,
                )
            };
        }
    }
}

/// The dataless-materialization policy of the calling thread, for a test.
#[cfg(all(test, target_os = "macos"))]
pub(crate) fn materialization_policy_of_this_thread() -> libc::c_int {
    // SAFETY: the call takes integers only and reads the policy of the
    // calling thread.
    unsafe {
        getiopolicy_np(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_THREAD,
        )
    }
}

/// The private-size attributes of one regular file, from `getattrlistat`.
///
/// Each field is `None` when the volume did not return the attribute.
/// `docs/RESOURCE_MODEL.md` section 8 defines how the scan uses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct PrivateAttributes {
    /// `ATTR_CMN_FILEID`, which is `st_ino` on APFS.
    pub(super) file_id: Option<u64>,
    /// `ATTR_CMNEXT_PRIVATESIZE`: the bytes that only this file uses. The
    /// value can be negative; the caller validates it.
    pub(super) private_size: Option<i64>,
    /// `ATTR_CMNEXT_CLONEID`: the identity of the clone family.
    pub(super) clone_id: Option<u64>,
    /// `ATTR_CMNEXT_CLONE_REFCNT`: the number of files in the clone family.
    pub(super) clone_count: Option<u32>,
}

/// The layout of the attribute buffer and the request constants of
/// `<sys/attr.h>` in the macOS 27.2 SDK.
#[cfg(target_os = "macos")]
mod attributes {
    use std::mem::{offset_of, size_of};

    /// `ATTR_CMNEXT_CLONE_REFCNT`. The `libc` crate does not have this
    /// constant.
    pub(super) const ATTR_CMNEXT_CLONE_REFCNT: libc::attrgroup_t = 0x0000_1000;

    pub(super) const COMMON: libc::attrgroup_t =
        libc::ATTR_CMN_RETURNED_ATTRS | libc::ATTR_CMN_FILEID;
    pub(super) const FORK: libc::attrgroup_t =
        libc::ATTR_CMNEXT_PRIVATESIZE | libc::ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_CLONE_REFCNT;
    /// `FSOPT_NOFOLLOW | FSOPT_PACK_INVAL_ATTRS | FSOPT_ATTR_CMN_EXTENDED`.
    /// With `FSOPT_PACK_INVAL_ATTRS`, each requested attribute has its
    /// place in the buffer, and the returned set tells which ones are valid.
    /// `FSOPT_ATTR_CMN_EXTENDED` makes the fork group carry the `CMNEXT`
    /// attributes.
    pub(super) const OPTIONS: libc::c_ulong =
        (libc::FSOPT_NOFOLLOW | libc::FSOPT_PACK_INVAL_ATTRS | libc::FSOPT_ATTR_CMN_EXTENDED)
            as libc::c_ulong;

    /// The buffer that the call writes: the length, the returned attribute
    /// set, then the values in the order of their bits, common group before
    /// fork group. The kernel aligns each value to 4 bytes, so a 64-bit
    /// value can be at an offset that is not a multiple of 8.
    #[repr(C, packed(4))]
    #[derive(Clone, Copy)]
    pub(super) struct Buffer {
        pub(super) length: u32,
        pub(super) returned: libc::attribute_set_t,
        pub(super) file_id: u64,
        pub(super) private_size: libc::off_t,
        pub(super) clone_id: u64,
        pub(super) clone_count: u32,
    }

    // The values of `<sys/attr.h>` and of `getattrlist(2)` in the SDK.
    const _: () = assert!(libc::ATTR_BIT_MAP_COUNT == 5);
    const _: () = assert!(libc::ATTR_CMN_RETURNED_ATTRS == 0x8000_0000);
    const _: () = assert!(libc::ATTR_CMN_FILEID == 0x0200_0000);
    const _: () = assert!(libc::ATTR_CMNEXT_PRIVATESIZE == 0x0000_0008);
    const _: () = assert!(libc::ATTR_CMNEXT_CLONEID == 0x0000_0100);
    const _: () = assert!(libc::FSOPT_NOFOLLOW == 0x0000_0001);
    const _: () = assert!(libc::FSOPT_PACK_INVAL_ATTRS == 0x0000_0008);
    const _: () = assert!(libc::FSOPT_ATTR_CMN_EXTENDED == 0x0000_0020);
    const _: () = assert!(size_of::<libc::attrlist>() == 24);
    const _: () = assert!(size_of::<libc::attribute_set_t>() == 20);
    const _: () = assert!(size_of::<libc::off_t>() == 8);
    const _: () = assert!(offset_of!(Buffer, returned) == 4);
    const _: () = assert!(offset_of!(Buffer, file_id) == 24);
    const _: () = assert!(offset_of!(Buffer, private_size) == 32);
    const _: () = assert!(offset_of!(Buffer, clone_id) == 40);
    const _: () = assert!(offset_of!(Buffer, clone_count) == 48);
    const _: () = assert!(size_of::<Buffer>() == 52);
}

/// Reads the private-size attributes of the regular file `name` of the
/// open directory `parent`. The call does not follow a symbolic link.
#[cfg(target_os = "macos")]
///
/// With `with_clone_count` false, the request has no
/// `ATTR_CMNEXT_CLONE_REFCNT`, which an older kernel can refuse with
/// `EINVAL`, and the result has no clone count.
pub(super) fn private_attributes(
    parent: BorrowedFd<'_>,
    name: &CStr,
    with_clone_count: bool,
) -> io::Result<PrivateAttributes> {
    let fork: libc::attrgroup_t = if with_clone_count {
        attributes::FORK
    } else {
        attributes::FORK & !attributes::ATTR_CMNEXT_CLONE_REFCNT
    };
    let mut request = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: attributes::COMMON,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: fork,
    };
    let mut buffer: MaybeUninit<attributes::Buffer> = MaybeUninit::zeroed();
    // SAFETY: `parent` is open for the call, `name` is a NUL-terminated
    // string that lives for the call, `request` is a valid `attrlist` for
    // the call, and `buffer` is valid for a write of its full size, which
    // is the size that the call gets. The call keeps no pointer after it
    // returns.
    let status: libc::c_int = unsafe {
        libc::getattrlistat(
            parent.as_raw_fd(),
            name.as_ptr(),
            (&raw mut request).cast(),
            buffer.as_mut_ptr().cast(),
            size_of::<attributes::Buffer>(),
            attributes::OPTIONS,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer was made with `zeroed`, and each field is an
    // integer, for which zero is a valid value. The call wrote at most the
    // size of the buffer.
    let buffer: attributes::Buffer = unsafe { buffer.assume_init() };
    let length: u32 = buffer.length;
    // Without the clone count, the layout ends before its field.
    let expected: usize = if with_clone_count {
        size_of::<attributes::Buffer>()
    } else {
        std::mem::offset_of!(attributes::Buffer, clone_count)
    };
    if usize::try_from(length).ok() != Some(expected) {
        // With `FSOPT_PACK_INVAL_ATTRS`, the length is the full layout.
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let returned: libc::attribute_set_t = buffer.returned;
    let valid = |group: libc::attrgroup_t, bit: libc::attrgroup_t| group & bit == bit;
    Ok(PrivateAttributes {
        file_id: valid(returned.commonattr, libc::ATTR_CMN_FILEID).then_some(buffer.file_id),
        private_size: valid(returned.forkattr, libc::ATTR_CMNEXT_PRIVATESIZE)
            .then_some(buffer.private_size),
        clone_id: valid(returned.forkattr, libc::ATTR_CMNEXT_CLONEID).then_some(buffer.clone_id),
        clone_count: (with_clone_count
            && valid(returned.forkattr, attributes::ATTR_CMNEXT_CLONE_REFCNT))
        .then_some(buffer.clone_count),
    })
}

/// A system that is not macOS reports no private size.
#[cfg(not(target_os = "macos"))]
pub(super) fn private_attributes(
    _parent: BorrowedFd<'_>,
    _name: &CStr,
    _with_clone_count: bool,
) -> io::Result<PrivateAttributes> {
    Ok(PrivateAttributes::default())
}

/// How the scanner reads the entries of a directory
/// (`docs/RESOURCE_MODEL.md` section 8, "Directory listing").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectoryListing {
    /// `getattrlistbulk(2)` on the directory descriptor: the names and the
    /// metadata of a batch of entries in one call, and `fstatat` only for
    /// an entry that the batch does not describe exactly. A volume that
    /// refuses the call is read with `readdir`. Only macOS has the call;
    /// another system uses `readdir`.
    #[default]
    Bulk,
    /// `readdir` for the names and one `fstatat` for each name.
    Readdir,
}

/// The size of the buffer of one `getattrlistbulk` call. The scanner holds
/// one buffer for each open directory of a bulk listing.
pub(super) const BULK_BUFFER_BYTES: usize = 32 * 1024;

/// The open directory of a scan, with the way its entries are read.
#[derive(Debug)]
pub(super) enum Listing {
    /// `readdir` names; the caller measures each name with `fstatat`.
    Stream(DirStream),
    /// `getattrlistbulk` batches.
    Bulk(BulkDir),
}

impl Listing {
    /// Makes the listing of an open directory. The listing takes the
    /// descriptor. With [`DirectoryListing::Bulk`], the first call reads
    /// the first batch; when that call fails, for example on a volume that
    /// does not support it, the directory is read with `readdir`, which
    /// gives the same names and reports a failure of its own.
    pub(super) fn open(descriptor: OwnedFd, method: DirectoryListing) -> io::Result<Self> {
        let descriptor: OwnedFd = match method {
            DirectoryListing::Readdir => descriptor,
            DirectoryListing::Bulk if !cfg!(target_os = "macos") => descriptor,
            DirectoryListing::Bulk => match BulkDir::start(descriptor) {
                Ok(bulk) => return Ok(Self::Bulk(bulk)),
                Err(descriptor) => {
                    // A failed call can have moved the offset of the
                    // directory; `readdir` starts at the offset.
                    // SAFETY: `descriptor` is an open descriptor that this
                    // function owns; the call takes integers only.
                    let _offset: libc::off_t =
                        unsafe { libc::lseek(descriptor.as_raw_fd(), 0, libc::SEEK_SET) };
                    #[cfg(test)]
                    bulk_test_support::FALLBACKS.with(|count| count.set(count.get() + 1));
                    descriptor
                }
            },
        };
        DirStream::from_descriptor(descriptor).map(Self::Stream)
    }

    /// The descriptor of the directory, for `openat`, `fstatat`, and
    /// `getattrlistat`.
    pub(super) fn descriptor(&self) -> BorrowedFd<'_> {
        match self {
            Self::Stream(stream) => stream.descriptor(),
            Self::Bulk(bulk) => bulk.descriptor.as_fd(),
        }
    }

    /// Reads the next entry: its name into `name`, with its NUL terminator,
    /// and into `metadata` the metadata of the listing when it is exactly
    /// the metadata of `fstatat`, else `None`. Returns `false` at the end of
    /// the directory. The names `.` and `..` are not given.
    pub(super) fn next_entry(
        &mut self,
        name: &mut Vec<u8>,
        metadata: &mut Option<RawMetadata>,
    ) -> io::Result<bool> {
        match self {
            Self::Stream(stream) => {
                *metadata = None;
                stream.next_name(name)
            }
            Self::Bulk(bulk) => bulk.next_entry(name, metadata),
        }
    }
}

/// A directory that the scanner reads with `getattrlistbulk(2)`.
///
/// Buffer invariants: `buffer` has [`BULK_BUFFER_BYTES`] bytes. After a
/// call that returned `count > 0` entries, the kernel wrote `count`
/// records from the start of the buffer, each beginning with its `u32`
/// length; `offset` is the start of the next unread record and `remaining`
/// the number of unread records. Each read of a record checks its bounds
/// against the buffer, so a record that does not agree with its length
/// gives an error and no read outside the buffer. The buffer is read only
/// as bytes; no reference to a kernel structure is made.
#[derive(Debug)]
pub(super) struct BulkDir {
    descriptor: OwnedFd,
    buffer: Vec<u8>,
    offset: usize,
    remaining: usize,
    /// The previous call returned 0: the directory has no more entry.
    finished: bool,
}

/// The attribute request of a bulk listing and its constants of
/// `<sys/attr.h>`, `<sys/vnode.h>`, and `<sys/stat.h>` in the macOS 27.2
/// SDK.
#[cfg(target_os = "macos")]
mod bulk_request {
    /// `ATTR_CMN_ERROR`. The `libc` crate does not have this constant.
    pub(super) const ATTR_CMN_ERROR: libc::attrgroup_t = 0x2000_0000;

    /// The common attributes, in the order in which the kernel packs them
    /// after `ATTR_CMN_RETURNED_ATTRS`: by increasing bit value.
    pub(super) const COMMON: libc::attrgroup_t = libc::ATTR_CMN_RETURNED_ATTRS
        | libc::ATTR_CMN_NAME
        | libc::ATTR_CMN_DEVID
        | libc::ATTR_CMN_OBJTYPE
        | libc::ATTR_CMN_MODTIME
        | libc::ATTR_CMN_CHGTIME
        | libc::ATTR_CMN_ACCTIME
        | libc::ATTR_CMN_OWNERID
        | libc::ATTR_CMN_FLAGS
        | libc::ATTR_CMN_FILEID
        | ATTR_CMN_ERROR;
    /// The file attributes, which the kernel packs after the common ones
    /// for an entry that is not a directory.
    pub(super) const FILE: libc::attrgroup_t =
        libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_ALLOCSIZE | libc::ATTR_FILE_DATALENGTH;

    const _: () = assert!(libc::ATTR_CMN_RETURNED_ATTRS == 0x8000_0000);
    const _: () = assert!(libc::ATTR_CMN_NAME == 0x0000_0001);
    const _: () = assert!(libc::ATTR_CMN_DEVID == 0x0000_0002);
    const _: () = assert!(libc::ATTR_CMN_OBJTYPE == 0x0000_0008);
    const _: () = assert!(libc::ATTR_CMN_MODTIME == 0x0000_0400);
    const _: () = assert!(libc::ATTR_CMN_CHGTIME == 0x0000_0800);
    const _: () = assert!(libc::ATTR_CMN_ACCTIME == 0x0000_1000);
    const _: () = assert!(libc::ATTR_CMN_OWNERID == 0x0000_8000);
    const _: () = assert!(libc::ATTR_CMN_FLAGS == 0x0004_0000);
    const _: () = assert!(libc::ATTR_CMN_FILEID == 0x0200_0000);
    const _: () = assert!(libc::ATTR_FILE_LINKCOUNT == 0x0000_0001);
    const _: () = assert!(libc::ATTR_FILE_ALLOCSIZE == 0x0000_0004);
    const _: () = assert!(libc::ATTR_FILE_DATALENGTH == 0x0000_0200);
    const _: () = assert!(size_of::<libc::attribute_set_t>() == 20);
    const _: () = assert!(size_of::<libc::attrreference_t>() == 8);
    const _: () = assert!(size_of::<libc::dev_t>() == 4);
    const _: () = assert!(size_of::<libc::uid_t>() == 4);
    const _: () = assert!(size_of::<libc::off_t>() == 8);
    const _: () = assert!(size_of::<libc::timespec>() == 16);
}

/// The fields of one bulk record, from its bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BulkFields {
    common: u32,
    file: u32,
    device: i32,
    object_type: u32,
    modified: (i64, i64),
    changed: (i64, i64),
    accessed: (i64, i64),
    owner: u32,
    flags: u32,
    file_id: u64,
    error: u32,
    link_count: u32,
    allocated: i64,
    data_length: i64,
}

/// Reads fixed-size values from a record in sequence. Each read is checked
/// against the end of the record.
struct RecordReader<'a> {
    record: &'a [u8],
    at: usize,
}

impl RecordReader<'_> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let end: usize = self.at.checked_add(N).ok_or_else(invalid_record)?;
        let bytes: [u8; N] = self
            .record
            .get(self.at..end)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(invalid_record)?;
        self.at = end;
        Ok(bytes)
    }

    fn u32(&mut self) -> io::Result<u32> {
        self.take::<4>().map(u32::from_ne_bytes)
    }

    fn i32(&mut self) -> io::Result<i32> {
        self.take::<4>().map(i32::from_ne_bytes)
    }

    fn u64(&mut self) -> io::Result<u64> {
        self.take::<8>().map(u64::from_ne_bytes)
    }

    fn i64(&mut self) -> io::Result<i64> {
        self.take::<8>().map(i64::from_ne_bytes)
    }

    fn timespec(&mut self) -> io::Result<(i64, i64)> {
        Ok((self.i64()?, self.i64()?))
    }
}

fn invalid_record() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

/// The attribute group bits of `<sys/attr.h>`, for the parser. The values
/// are the same on each system; only macOS sends the request.
mod bits {
    pub(super) const NAME: u32 = 0x0000_0001;
    pub(super) const DEVID: u32 = 0x0000_0002;
    pub(super) const OBJTYPE: u32 = 0x0000_0008;
    pub(super) const MODTIME: u32 = 0x0000_0400;
    pub(super) const CHGTIME: u32 = 0x0000_0800;
    pub(super) const ACCTIME: u32 = 0x0000_1000;
    pub(super) const OWNERID: u32 = 0x0000_8000;
    pub(super) const FLAGS: u32 = 0x0004_0000;
    pub(super) const FILEID: u32 = 0x0200_0000;
    pub(super) const ERROR: u32 = 0x2000_0000;
    pub(super) const FILE_LINKCOUNT: u32 = 0x0000_0001;
    pub(super) const FILE_ALLOCSIZE: u32 = 0x0000_0004;
    pub(super) const FILE_DATALENGTH: u32 = 0x0000_0200;
    /// The common attributes that an exact record needs.
    pub(super) const NEEDED_COMMON: u32 =
        DEVID | OBJTYPE | MODTIME | CHGTIME | ACCTIME | OWNERID | FLAGS | FILEID;
    /// The file attributes that an exact record needs.
    pub(super) const NEEDED_FILE: u32 = FILE_LINKCOUNT | FILE_ALLOCSIZE | FILE_DATALENGTH;
    /// `UF_COMPRESSED` of `<sys/stat.h>`.
    pub(super) const UF_COMPRESSED: u32 = 0x0000_0020;
    /// `SF_DATALESS` of `<sys/stat.h>`.
    pub(super) const SF_DATALESS: u32 = 0x4000_0000;
    /// `VREG`, `VDIR`, and `VLNK` of `enum vtype` in `<sys/vnode.h>`.
    pub(super) const VREG: u32 = 1;
    pub(super) const VDIR: u32 = 2;
    pub(super) const VLNK: u32 = 5;
}

/// Parses one record: the name into `name`, with its NUL terminator, and
/// the fields. The record has its length, the returned attribute set (the
/// common, volume, directory, file, and fork groups), `ATTR_CMN_ERROR`
/// when it is returned, and then each other returned attribute in the
/// order of its bit, the common group first.
/// `ATTR_CMN_NAME` is an `attrreference_t` whose offset is relative to its
/// own position in the record.
fn parse_record(record: &[u8], name: &mut Vec<u8>) -> io::Result<BulkFields> {
    let mut reader = RecordReader { record, at: 0 };
    let _length: u32 = reader.u32()?;
    let common: u32 = reader.u32()?;
    let _volume: u32 = reader.u32()?;
    let directory: u32 = reader.u32()?;
    let file: u32 = reader.u32()?;
    let _fork: u32 = reader.u32()?;
    let mut fields = BulkFields {
        common,
        file,
        ..BulkFields::default()
    };
    // `ATTR_CMN_ERROR` is right after the returned attribute set, before
    // each other attribute (`getattrlistbulk(2)`).
    if common & bits::ERROR != 0 {
        fields.error = reader.u32()?;
    }
    if common & bits::NAME == 0 {
        return Err(invalid_record());
    }
    let reference_at: usize = reader.at;
    let offset: i32 = reader.i32()?;
    let length: u32 = reader.u32()?;
    let start: usize = usize::try_from(
        i64::from(offset) + i64::try_from(reference_at).map_err(|_| invalid_record())?,
    )
    .map_err(|_| invalid_record())?;
    let end: usize = start
        .checked_add(usize::try_from(length).map_err(|_| invalid_record())?)
        .ok_or_else(invalid_record)?;
    let text: &[u8] = record.get(start..end).ok_or_else(invalid_record)?;
    // The length counts the NUL terminator; the name ends at the first NUL.
    let until_nul: usize = text
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(invalid_record)?;
    name.clear();
    name.extend_from_slice(&text[..=until_nul]);
    if common & bits::DEVID != 0 {
        fields.device = reader.i32()?;
    }
    if common & bits::OBJTYPE != 0 {
        fields.object_type = reader.u32()?;
    }
    if common & bits::MODTIME != 0 {
        fields.modified = reader.timespec()?;
    }
    if common & bits::CHGTIME != 0 {
        fields.changed = reader.timespec()?;
    }
    if common & bits::ACCTIME != 0 {
        fields.accessed = reader.timespec()?;
    }
    if common & bits::OWNERID != 0 {
        fields.owner = reader.u32()?;
    }
    if common & bits::FLAGS != 0 {
        fields.flags = reader.u32()?;
    }
    if common & bits::FILEID != 0 {
        fields.file_id = reader.u64()?;
    }
    // The request has no directory attribute: a record with one is not a
    // record of this request.
    if directory != 0 {
        return Err(invalid_record());
    }
    if file & bits::FILE_LINKCOUNT != 0 {
        fields.link_count = reader.u32()?;
    }
    if file & bits::FILE_ALLOCSIZE != 0 {
        fields.allocated = reader.i64()?;
    }
    if file & bits::FILE_DATALENGTH != 0 {
        fields.data_length = reader.i64()?;
    }
    Ok(fields)
}

/// The metadata of a record, when it is exactly the metadata that
/// `fstatat` with `AT_SYMLINK_NOFOLLOW` gives for the entry. `None` makes
/// the caller measure the entry with `fstatat`: a record with an error, a
/// record without an attribute that the scanner uses, a directory (its
/// device and its size are those of the covered object at a mount point,
/// and the scanner opens it anyway), a compressed file (whose sizes the
/// kernel can report another way), and an object with several names (so
/// that hard-link deduplication keeps the identity of `st_ino`).
fn exact_metadata(fields: &BulkFields) -> Option<RawMetadata> {
    if fields.error != 0
        || fields.common & bits::NEEDED_COMMON != bits::NEEDED_COMMON
        || fields.file & bits::NEEDED_FILE != bits::NEEDED_FILE
        || fields.object_type == bits::VDIR
        || fields.flags & bits::UF_COMPRESSED != 0
        || fields.link_count != 1
    {
        return None;
    }
    let kind: EntryKind = match fields.object_type {
        bits::VREG => EntryKind::File,
        bits::VLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    // `st_blocks` is the allocation rounded up to units of 512 bytes. A
    // negative allocation stays negative, so the caller refuses it.
    let blocks: i64 = if fields.allocated < 0 {
        fields.allocated
    } else {
        fields.allocated / 512 + i64::from(fields.allocated % 512 != 0)
    };
    Some(RawMetadata {
        kind,
        size: fields.data_length,
        blocks,
        link_count: u64::from(fields.link_count),
        device: Some(DeviceNumber::new(fields.device)),
        inode: fields.file_id,
        dataless: fields.flags & bits::SF_DATALESS != 0,
        compressed: false,
        owner: fields.owner,
        modified: fields.modified,
        changed: fields.changed,
        accessed: fields.accessed,
    })
}

#[cfg(target_os = "macos")]
const _: () = assert!(bits::ERROR == bulk_request::ATTR_CMN_ERROR);
#[cfg(target_os = "macos")]
const _: () = assert!(bits::UF_COMPRESSED == libc::UF_COMPRESSED);
#[cfg(target_os = "macos")]
const _: () = assert!(bits::SF_DATALESS == SF_DATALESS);

/// The record that starts at `offset` of a batch `buffer`, and the offset
/// of the next record. A record has at least its length and the returned
/// attribute set (24 bytes), and its length keeps it in the buffer.
fn split_record(buffer: &[u8], offset: usize) -> io::Result<(&[u8], usize)> {
    let header: [u8; 4] = buffer
        .get(offset..offset.saturating_add(4))
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(invalid_record)?;
    let length: usize =
        usize::try_from(u32::from_ne_bytes(header)).map_err(|_| invalid_record())?;
    let end: usize = offset
        .checked_add(length)
        .filter(|end| *end <= buffer.len() && length >= 24)
        .ok_or_else(invalid_record)?;
    let record: &[u8] = buffer.get(offset..end).ok_or_else(invalid_record)?;
    Ok((record, end))
}

/// One entry of [`fuzz_bulk_records`]: the name with its NUL terminator,
/// and whether the record gave the metadata of `fstatat` exactly.
#[cfg(feature = "test-support")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzBulkEntry {
    /// The name, with its NUL terminator.
    pub name: Vec<u8>,
    /// The record was exact, so the scanner would not call `fstatat`.
    pub exact: bool,
    /// The exact record named a directory.
    pub exact_directory: bool,
}

/// The fuzz entry of the `getattrlistbulk(2)` record parser (`fuzz/`,
/// VAL-14): reads at most `count` records from a batch `buffer` as
/// the scanner reads a batch of the kernel, and stops at the first record
/// that is not valid. A file name in a record is chosen by whoever named
/// the file. Only a build with the feature `test-support` has it.
#[cfg(feature = "test-support")]
#[must_use]
pub fn fuzz_bulk_records(buffer: &[u8], count: usize) -> Vec<FuzzBulkEntry> {
    let mut entries: Vec<FuzzBulkEntry> = Vec::new();
    let mut offset: usize = 0;
    let mut name: Vec<u8> = Vec::new();
    for _ in 0..count {
        let Ok((record, end)) = split_record(buffer, offset) else {
            break;
        };
        offset = end;
        let Ok(fields) = parse_record(record, &mut name) else {
            break;
        };
        let metadata: Option<RawMetadata> = exact_metadata(&fields);
        entries.push(FuzzBulkEntry {
            name: name.clone(),
            exact: metadata.is_some(),
            exact_directory: metadata.is_some_and(|metadata| metadata.kind == EntryKind::Directory),
        });
    }
    entries
}

impl BulkDir {
    /// Reads the first batch. Returns the descriptor when the call fails.
    fn start(descriptor: OwnedFd) -> Result<Self, OwnedFd> {
        let mut bulk = Self {
            descriptor,
            buffer: vec![0; BULK_BUFFER_BYTES],
            offset: 0,
            remaining: 0,
            finished: false,
        };
        match bulk.fill() {
            Ok(()) => Ok(bulk),
            Err(_) => Err(bulk.descriptor),
        }
    }

    /// Reads the next batch into the buffer.
    #[cfg(target_os = "macos")]
    fn fill(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if bulk_test_support::REFUSE.with(std::cell::Cell::get) {
            return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
        }
        let mut request = libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: bulk_request::COMMON,
            volattr: 0,
            dirattr: 0,
            fileattr: bulk_request::FILE,
            forkattr: 0,
        };
        // SAFETY: `descriptor` is an open directory that this value owns,
        // `request` is a valid `attrlist` for the call, and `buffer` is
        // valid for a write of its full length, which is the size that the
        // call gets. The call keeps no pointer after it returns. The
        // options are 0: no attribute is packed that the returned set does
        // not name.
        let count: libc::c_int = unsafe {
            libc::getattrlistbulk(
                self.descriptor.as_raw_fd(),
                (&raw mut request).cast(),
                self.buffer.as_mut_ptr().cast(),
                self.buffer.len(),
                0,
            )
        };
        self.offset = 0;
        match usize::try_from(count) {
            Err(_) => Err(io::Error::last_os_error()),
            Ok(0) => {
                self.finished = true;
                self.remaining = 0;
                // The directory has no more entry: release the buffer.
                self.buffer = Vec::new();
                Ok(())
            }
            Ok(count) => {
                self.remaining = count;
                Ok(())
            }
        }
    }

    /// This system has no `getattrlistbulk`.
    #[cfg(not(target_os = "macos"))]
    fn fill(&mut self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn next_entry(
        &mut self,
        name: &mut Vec<u8>,
        metadata: &mut Option<RawMetadata>,
    ) -> io::Result<bool> {
        loop {
            if self.remaining == 0 {
                if self.finished {
                    return Ok(false);
                }
                self.fill()?;
                continue;
            }
            let (record, end): (&[u8], usize) = split_record(&self.buffer, self.offset)?;
            self.offset = end;
            self.remaining -= 1;
            let fields: BulkFields = parse_record(record, name)?;
            let bytes: &[u8] = name.strip_suffix(&[0]).unwrap_or(name);
            if bytes == b"." || bytes == b".." {
                continue;
            }
            *metadata = exact_metadata(&fields);
            return Ok(true);
        }
    }
}

/// The injection of a test: a volume that refuses `getattrlistbulk`, and
/// the count of the directories that the scan then read with `readdir`.
/// Both are of the calling thread, which is the thread of the scan.
#[cfg(test)]
pub(super) mod bulk_test_support {
    use std::cell::Cell;

    thread_local! {
        pub(in crate::scan) static REFUSE: Cell<bool> = const { Cell::new(false) };
        pub(in crate::scan) static FALLBACKS: Cell<u64> = const { Cell::new(0) };
    }
}

#[cfg(test)]
mod bulk_tests {
    use super::{BulkFields, bits, exact_metadata, parse_record};
    use crate::scan::model::EntryKind;

    /// A record as the kernel packs it, from the fields of `fields`.
    fn record(fields: &BulkFields, name: &[u8]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        for group in [fields.common, 0, 0, fields.file, 0] {
            body.extend_from_slice(&group.to_ne_bytes());
        }
        if fields.common & bits::ERROR != 0 {
            body.extend_from_slice(&fields.error.to_ne_bytes());
        }
        // The name reference; its offset is set below.
        let reference_at: usize = 4 + body.len();
        body.extend_from_slice(&[0; 8]);
        if fields.common & bits::DEVID != 0 {
            body.extend_from_slice(&fields.device.to_ne_bytes());
        }
        if fields.common & bits::OBJTYPE != 0 {
            body.extend_from_slice(&fields.object_type.to_ne_bytes());
        }
        for (bit, time) in [
            (bits::MODTIME, fields.modified),
            (bits::CHGTIME, fields.changed),
            (bits::ACCTIME, fields.accessed),
        ] {
            if fields.common & bit != 0 {
                body.extend_from_slice(&time.0.to_ne_bytes());
                body.extend_from_slice(&time.1.to_ne_bytes());
            }
        }
        if fields.common & bits::OWNERID != 0 {
            body.extend_from_slice(&fields.owner.to_ne_bytes());
        }
        if fields.common & bits::FLAGS != 0 {
            body.extend_from_slice(&fields.flags.to_ne_bytes());
        }
        if fields.common & bits::FILEID != 0 {
            body.extend_from_slice(&fields.file_id.to_ne_bytes());
        }
        if fields.file & bits::FILE_LINKCOUNT != 0 {
            body.extend_from_slice(&fields.link_count.to_ne_bytes());
        }
        if fields.file & bits::FILE_ALLOCSIZE != 0 {
            body.extend_from_slice(&fields.allocated.to_ne_bytes());
        }
        if fields.file & bits::FILE_DATALENGTH != 0 {
            body.extend_from_slice(&fields.data_length.to_ne_bytes());
        }
        let name_at: usize = 4 + body.len();
        body.extend_from_slice(name);
        body.push(0);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let offset: i32 = i32::try_from(name_at - reference_at).unwrap();
        let length: u32 = u32::try_from(name.len() + 1).unwrap();
        let at: usize = reference_at - 4;
        body[at..at + 4].copy_from_slice(&offset.to_ne_bytes());
        body[at + 4..at + 8].copy_from_slice(&length.to_ne_bytes());
        let total: u32 = u32::try_from(body.len() + 4).unwrap();
        let mut record: Vec<u8> = total.to_ne_bytes().to_vec();
        record.extend_from_slice(&body);
        record
    }

    fn file_fields() -> BulkFields {
        BulkFields {
            common: 0x8000_0000 | bits::NAME | bits::NEEDED_COMMON | bits::ERROR,
            file: bits::NEEDED_FILE,
            device: 16_777_234,
            object_type: 1,
            modified: (1_800_000_000, 5),
            changed: (1_800_000_001, 6),
            accessed: (1_800_000_002, 7),
            owner: 501,
            flags: 0,
            file_id: 42,
            error: 0,
            link_count: 1,
            allocated: 4_097,
            data_length: 4_000,
        }
    }

    #[test]
    fn a_record_of_a_regular_file_gives_the_metadata_of_fstatat() {
        let fields = file_fields();
        let mut name: Vec<u8> = Vec::new();
        let parsed = parse_record(&record(&fields, b"data.bin"), &mut name).unwrap();
        assert_eq!(parsed, fields);
        assert_eq!(name, b"data.bin\0");
        let metadata = exact_metadata(&parsed).unwrap();
        assert_eq!(metadata.kind, EntryKind::File);
        assert_eq!(metadata.size, 4_000);
        // 4,097 bytes are 9 units of 512 bytes, rounded up.
        assert_eq!(metadata.blocks, 9);
        assert_eq!(metadata.inode, 42);
        assert_eq!(metadata.link_count, 1);
        assert_eq!(metadata.owner, 501);
        assert_eq!(metadata.modified, (1_800_000_000, 5));
        assert_eq!(metadata.changed, (1_800_000_001, 6));
        assert_eq!(metadata.accessed, (1_800_000_002, 7));
        assert!(!metadata.dataless && !metadata.compressed);
    }

    #[test]
    fn an_entry_that_the_record_does_not_describe_exactly_is_measured_again() {
        let mut name: Vec<u8> = Vec::new();
        let cases: [fn(&mut BulkFields); 6] = [
            |fields| fields.object_type = 2,
            |fields| fields.flags = bits::UF_COMPRESSED,
            |fields| fields.link_count = 2,
            |fields| fields.error = 13,
            |fields| fields.common &= !bits::FILEID,
            |fields| fields.file &= !bits::FILE_ALLOCSIZE,
        ];
        for change in cases {
            let mut fields = file_fields();
            change(&mut fields);
            let parsed = parse_record(&record(&fields, b"x"), &mut name).unwrap();
            assert_eq!(exact_metadata(&parsed), None, "{fields:?}");
        }
        // A symbolic link and a dataless file have exact metadata.
        let mut link = file_fields();
        link.object_type = 5;
        let parsed = parse_record(&record(&link, b"l"), &mut name).unwrap();
        assert_eq!(exact_metadata(&parsed).unwrap().kind, EntryKind::Symlink);
        let mut dataless = file_fields();
        dataless.flags = bits::SF_DATALESS;
        let parsed = parse_record(&record(&dataless, b"d"), &mut name).unwrap();
        assert!(exact_metadata(&parsed).unwrap().dataless);
    }

    #[test]
    fn an_error_record_has_its_name_and_is_measured_again() {
        // The kernel returns only the name and the error of an entry whose
        // attributes it could not read.
        let fields = BulkFields {
            common: 0x8000_0000 | bits::NAME | bits::ERROR,
            file: 0,
            error: 13,
            ..BulkFields::default()
        };
        let whole: Vec<u8> = record(&fields, b"secret.bin");
        // The error is the first value after the attribute set.
        assert_eq!(whole[24..28], 13_u32.to_ne_bytes());
        let mut name: Vec<u8> = Vec::new();
        let parsed = parse_record(&whole, &mut name).unwrap();
        assert_eq!(name, b"secret.bin\0");
        assert_eq!(parsed.error, 13);
        assert_eq!(exact_metadata(&parsed), None);
    }

    #[test]
    fn a_record_that_does_not_agree_with_its_length_is_refused() {
        let mut name: Vec<u8> = Vec::new();
        let whole: Vec<u8> = record(&file_fields(), b"name");
        for cut in [3, 20, 30, whole.len() - 8] {
            assert!(parse_record(&whole[..cut], &mut name).is_err(), "{cut}");
        }
        // A name reference outside the record.
        let mut far: Vec<u8> = whole.clone();
        far[28..32].copy_from_slice(&4_000_i32.to_ne_bytes());
        assert!(parse_record(&far, &mut name).is_err());
        // A name without a NUL terminator in its length.
        let mut open: Vec<u8> = whole;
        open[32..36].copy_from_slice(&2_u32.to_ne_bytes());
        assert!(parse_record(&open, &mut name).is_err());
    }

    #[test]
    fn a_batch_is_split_by_the_length_of_each_record() {
        let mut batch: Vec<u8> = record(&file_fields(), b"a");
        let mut directory = file_fields();
        directory.object_type = 2;
        batch.extend_from_slice(&record(&directory, b"src"));
        let entries = super::fuzz_bulk_records(&batch, 8);
        let names: Vec<&[u8]> = entries.iter().map(|entry| &entry.name[..]).collect();
        assert_eq!(names, [&b"a\0"[..], &b"src\0"[..]]);
        assert!(entries[0].exact && !entries[1].exact);
        // The claimed count bounds the records that are read.
        assert_eq!(super::fuzz_bulk_records(&batch, 1).len(), 1);
        // A length past the end of the batch, and a length shorter than the
        // attribute set, stop the batch.
        let mut long: Vec<u8> = batch.clone();
        long[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(super::fuzz_bulk_records(&long, 8).len(), 0);
        let mut short: Vec<u8> = batch;
        short[..4].copy_from_slice(&20_u32.to_ne_bytes());
        assert_eq!(super::fuzz_bulk_records(&short, 8).len(), 0);
    }
}
