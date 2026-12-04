//! The native calls of the owner executor: the responsibility functions of
//! the system, the suspended start, the vnode of the main text, and the
//! process table.
//!
//! Owner decision D1 of 2026-11-22: each command starts with the
//! responsibility disclaim, so it is its own responsible process and gets
//! no privacy (TCC) permission of Svalnir. The two functions are private
//! functions of `libquarantine`, a part of `libSystem`, and the executor
//! resolves them with `dlsym`. A function that is absent refuses the
//! command: no command starts without the disclaim.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use svalnir_core::file::FileObjectEvidence;
use svalnir_core::process::ProcessStartTime;

/// The names of the responsibility functions and of their image.
///
/// [`Responsibility::resolve`] loads the image and calls the functions with
/// the signatures of the system functions, so a value that names another
/// image or function would call code with a wrong signature. The type and
/// its fields are therefore private to the crate: no public API can choose
/// the image or a symbol. The crate uses the [`Default`] names, and a test
/// replaces a name only with the name of a function that is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResponsibilitySymbols {
    /// The path of the image that has the two functions.
    pub(crate) image: &'static CStr,
    /// The function that sets the disclaim in the start attributes.
    pub(crate) disclaim: &'static CStr,
    /// The function that gives the responsible process of a process.
    pub(crate) responsible: &'static CStr,
}

impl Default for ResponsibilitySymbols {
    fn default() -> Self {
        Self {
            image: c"/usr/lib/system/libquarantine.dylib",
            disclaim: c"responsibility_spawnattrs_setdisclaim",
            responsible: c"responsibility_get_pid_responsible_for_pid",
        }
    }
}

type DisclaimFn = unsafe extern "C" fn(*mut libc::posix_spawnattr_t, c_int) -> c_int;
type ResponsibleFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;

/// The two resolved responsibility functions.
#[derive(Debug, Clone, Copy)]
pub(super) struct Responsibility {
    disclaim: DisclaimFn,
    responsible: ResponsibleFn,
}

/// The address of the symbol `name` of `handle`. `None` when it is absent.
fn symbol(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
    // SAFETY: `handle` is a handle of `dlopen`, and `name` is a valid C
    // string that lives for the call.
    let address: *mut c_void = unsafe { libc::dlsym(handle, name.as_ptr()) };
    (!address.is_null()).then_some(address)
}

impl Responsibility {
    /// Resolves the functions of `symbols`. `None` when the image or a
    /// function is absent.
    pub(super) fn resolve(symbols: &ResponsibilitySymbols) -> Option<Self> {
        // SAFETY: `image` is a valid C string. The image is a part of
        // `libSystem`, which each process has loaded, so `RTLD_NOLOAD` gives
        // its handle and loads no code. The handle is not closed: the image
        // stays loaded for the life of the process.
        let mut handle: *mut c_void =
            unsafe { libc::dlopen(symbols.image.as_ptr(), libc::RTLD_LAZY | libc::RTLD_NOLOAD) };
        if handle.is_null() {
            // SAFETY: as above; the image is a system library of the
            // shared cache.
            handle = unsafe { libc::dlopen(symbols.image.as_ptr(), libc::RTLD_LAZY) };
        }
        if handle.is_null() {
            return None;
        }
        let disclaim: *mut c_void = symbol(handle, symbols.disclaim)?;
        let responsible: *mut c_void = symbol(handle, symbols.responsible)?;
        // SAFETY: the symbol is the function of the system `int
        // responsibility_spawnattrs_setdisclaim(posix_spawnattr_t *, int)`:
        // `ResponsibilitySymbols` is private to the crate, which names only
        // the system functions (or, in a test, a function that is absent).
        // A function pointer has the size and the representation of a data
        // pointer on the platforms of this crate.
        let disclaim: DisclaimFn =
            unsafe { std::mem::transmute::<*mut c_void, DisclaimFn>(disclaim) };
        // SAFETY: the symbol is the function of the system `pid_t
        // responsibility_get_pid_responsible_for_pid(pid_t)`, as above.
        let responsible: ResponsibleFn =
            unsafe { std::mem::transmute::<*mut c_void, ResponsibleFn>(responsible) };
        Some(Self {
            disclaim,
            responsible,
        })
    }

    /// The responsible process of `pid`. `None` when the call fails.
    pub(super) fn responsible_for(self, pid: libc::pid_t) -> Option<libc::pid_t> {
        // SAFETY: the function takes a process ID and no pointer.
        let responsible: libc::pid_t = unsafe { (self.responsible)(pid) };
        (responsible > 0).then_some(responsible)
    }
}

/// A process that the executor started suspended, with the read ends of
/// its standard output and standard error.
#[derive(Debug)]
pub(super) struct Started {
    pub(super) pid: libc::pid_t,
    pub(super) stdout: OwnedFd,
    pub(super) stderr: OwnedFd,
}

/// The reason a start failed.
#[derive(Debug)]
pub(super) enum StartFailure {
    /// The disclaim could not be set in the start attributes.
    Disclaim,
    /// The system refused the start, or a preparation failed.
    Spawn,
}

/// A pipe with the close-on-exec flag on each end.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends: [c_int; 2] = [0; 2];
    // SAFETY: `ends` has room for the two descriptors that `pipe` writes.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe` returned a new descriptor that nothing else owns.
    let read: OwnedFd = unsafe { OwnedFd::from_raw_fd(ends[0]) };
    // SAFETY: as above, for the second descriptor.
    let write: OwnedFd = unsafe { OwnedFd::from_raw_fd(ends[1]) };
    for end in [ends[0], ends[1]] {
        // SAFETY: `end` is an open descriptor of this function.
        if unsafe { libc::fcntl(end, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

fn check(result: c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result))
    }
}

/// The start attributes of one start. Drop destroys them.
struct Attributes(libc::posix_spawnattr_t);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::posix_spawnattr_t>::uninit();
        // SAFETY: `raw` has room for one object, which the call initializes.
        check(unsafe { libc::posix_spawnattr_init(raw.as_mut_ptr()) })?;
        // SAFETY: the call above initialized the object.
        Ok(Self(unsafe { raw.assume_init() }))
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the object was initialized by `new` and is destroyed one
        // time here.
        unsafe { libc::posix_spawnattr_destroy(&raw mut self.0) };
    }
}

/// The file actions of one start. Drop destroys them.
struct Actions(libc::posix_spawn_file_actions_t);

impl Actions {
    fn new() -> io::Result<Self> {
        let mut raw = MaybeUninit::<libc::posix_spawn_file_actions_t>::uninit();
        // SAFETY: `raw` has room for one object, which the call initializes.
        check(unsafe { libc::posix_spawn_file_actions_init(raw.as_mut_ptr()) })?;
        // SAFETY: the call above initialized the object.
        Ok(Self(unsafe { raw.assume_init() }))
    }
}

impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: the object was initialized by `new` and is destroyed one
        // time here.
        unsafe { libc::posix_spawn_file_actions_destroy(&raw mut self.0) };
    }
}

/// A full signal set and an empty signal set.
fn signal_sets() -> (libc::sigset_t, libc::sigset_t) {
    let mut all = MaybeUninit::<libc::sigset_t>::uninit();
    let mut none = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `all` has room for one set, which the call fills.
    unsafe { libc::sigfillset(all.as_mut_ptr()) };
    // SAFETY: `none` has room for one set, which the call empties.
    unsafe { libc::sigemptyset(none.as_mut_ptr()) };
    // SAFETY: the two calls above initialized the two sets.
    let all: libc::sigset_t = unsafe { all.assume_init() };
    // SAFETY: as above.
    let none: libc::sigset_t = unsafe { none.assume_init() };
    (all, none)
}

/// The start attributes of a command: the flags, its own process group,
/// the default action of each signal, no blocked signal, and the
/// responsibility disclaim.
fn attributes(responsibility: Responsibility) -> Result<Attributes, StartFailure> {
    let mut attributes: Attributes = Attributes::new().map_err(|_| StartFailure::Spawn)?;
    let flags: c_int = libc::POSIX_SPAWN_SETPGROUP
        | libc::POSIX_SPAWN_SETSIGDEF
        | libc::POSIX_SPAWN_SETSIGMASK
        | libc::POSIX_SPAWN_START_SUSPENDED
        | libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
    let flags: libc::c_short = libc::c_short::try_from(flags).map_err(|_| StartFailure::Spawn)?;
    let (all, none) = signal_sets();
    let raw: *mut libc::posix_spawnattr_t = &raw mut attributes.0;
    // SAFETY: `raw` is an initialized attribute object of this function.
    check(unsafe { libc::posix_spawnattr_setflags(raw, flags) })
        .map_err(|_| StartFailure::Spawn)?;
    // SAFETY: as above.
    check(unsafe { libc::posix_spawnattr_setpgroup(raw, 0) }).map_err(|_| StartFailure::Spawn)?;
    // SAFETY: as above; `all` lives for the call.
    check(unsafe { libc::posix_spawnattr_setsigdefault(raw, &raw const all) })
        .map_err(|_| StartFailure::Spawn)?;
    // SAFETY: as above; `none` lives for the call.
    check(unsafe { libc::posix_spawnattr_setsigmask(raw, &raw const none) })
        .map_err(|_| StartFailure::Spawn)?;
    // SAFETY: the function of the system takes an initialized attribute
    // object and an integer.
    if unsafe { (responsibility.disclaim)(raw, 1) } != 0 {
        return Err(StartFailure::Disclaim);
    }
    Ok(attributes)
}

/// The file actions of a command: `/dev/null` as its standard input, the
/// two pipes as its standard output and standard error, and its working
/// directory.
fn actions(stdout: &OwnedFd, stderr: &OwnedFd, directory: &CStr) -> io::Result<Actions> {
    let mut actions: Actions = Actions::new()?;
    let raw: *mut libc::posix_spawn_file_actions_t = &raw mut actions.0;
    // SAFETY: `raw` is an initialized object of this function, and the path
    // is a valid C string.
    check(unsafe {
        libc::posix_spawn_file_actions_addopen(raw, 0, c"/dev/null".as_ptr(), libc::O_RDONLY, 0)
    })?;
    // SAFETY: as above; the descriptor is open for the call.
    check(unsafe { libc::posix_spawn_file_actions_adddup2(raw, stdout.as_raw_fd(), 1) })?;
    // SAFETY: as above.
    check(unsafe { libc::posix_spawn_file_actions_adddup2(raw, stderr.as_raw_fd(), 2) })?;
    // SAFETY: as above; `directory` is a valid C string.
    check(unsafe { libc::posix_spawn_file_actions_addchdir_np(raw, directory.as_ptr()) })?;
    Ok(actions)
}

/// Starts `path` suspended, with `arguments` as its argument vector (the
/// first one is its name), only `environment`, the working directory
/// `directory`, `/dev/null` as its standard input, two pipes as its standard
/// output and standard error, no other inherited descriptor, the default
/// action of each signal, no blocked signal, a process group of its own,
/// and the responsibility disclaim.
pub(super) fn spawn_suspended(
    responsibility: Responsibility,
    path: &CStr,
    arguments: &[CString],
    environment: &[CString],
    directory: &CStr,
) -> Result<Started, StartFailure> {
    let (stdout_read, stdout_write) = pipe().map_err(|_| StartFailure::Spawn)?;
    let (stderr_read, stderr_write) = pipe().map_err(|_| StartFailure::Spawn)?;
    let attributes: Attributes = attributes(responsibility)?;
    let actions: Actions =
        actions(&stdout_write, &stderr_write, directory).map_err(|_| StartFailure::Spawn)?;
    let mut argv: Vec<*mut c_char> = arguments
        .iter()
        .map(|argument| argument.as_ptr().cast_mut())
        .collect();
    argv.push(ptr::null_mut());
    let mut envp: Vec<*mut c_char> = environment
        .iter()
        .map(|entry| entry.as_ptr().cast_mut())
        .collect();
    envp.push(ptr::null_mut());
    let mut pid: libc::pid_t = 0;
    // SAFETY: `path`, each argument, and each entry are valid C strings
    // that live for the call, the two vectors end with a null pointer, and
    // the attributes and the actions are initialized.
    let result: c_int = unsafe {
        libc::posix_spawn(
            &raw mut pid,
            path.as_ptr(),
            &raw const actions.0,
            &raw const attributes.0,
            argv.as_ptr(),
            envp.as_ptr(),
        )
    };
    drop(attributes);
    drop(actions);
    drop(stdout_write);
    drop(stderr_write);
    check(result).map_err(|_| StartFailure::Spawn)?;
    Ok(Started {
        pid,
        stdout: stdout_read,
        stderr: stderr_read,
    })
}

/// `struct proc_regioninfo` of `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
struct RegionInfo {
    protection: u32,
    max_protection: u32,
    inheritance: u32,
    flags: u32,
    offset: u64,
    behavior: u32,
    user_wired_count: u32,
    user_tag: u32,
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    pages_dirtied: u32,
    ref_count: u32,
    shadow_depth: u32,
    share_mode: u32,
    private_pages_resident: u32,
    shared_pages_resident: u32,
    obj_id: u32,
    depth: u32,
    address: u64,
    size: u64,
}

/// `struct proc_regionwithpathinfo` of `<sys/proc_info.h>`.
#[repr(C)]
struct RegionWithPath {
    region: RegionInfo,
    vnode: libc::vnode_info_path,
}

/// `PROC_PIDREGIONPATHINFO` of `<sys/proc_info.h>`.
const PROC_PIDREGIONPATHINFO: c_int = 8;

/// The execute bit of a region protection (`VM_PROT_EXECUTE`).
const VM_PROT_EXECUTE: u32 = 4;

/// The largest number of regions that the reading examines. A suspended
/// process has few: its main executable, `dyld`, and its stacks and heaps.
const MAX_REGIONS: usize = 4096;

/// The dynamic loader, which the kernel maps in each new process.
const DYLD_PATH: &str = "/usr/lib/dyld";

/// One reading of the first region of a process at or above an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RegionRead {
    /// A region: its start, its size, and the device and the inode of its
    /// file when it is a file-backed executable region.
    Region {
        /// The start address of the region.
        address: u64,
        /// The size of the region in bytes.
        size: u64,
        /// The device and the inode of the file of an executable region.
        executable_file: Option<(u32, u64)>,
    },
    /// No region at or above the address: the end of the map.
    End,
    /// The reading failed: the process is gone, the call was refused, or
    /// the call wrote a partial value.
    Failed,
}

/// The device and the inode of each file-backed executable region, in
/// address sequence, from the readings of `read` from address 0 to the end
/// of the map.
///
/// `None` when a reading fails at any point of the walk, when a region
/// does not advance the address, or when the map has more than
/// [`MAX_REGIONS`] regions: a partial list is never a result, so a caller
/// cannot compare the main text with incomplete data.
pub(super) fn walk_regions(mut read: impl FnMut(u64) -> RegionRead) -> Option<Vec<(u32, u64)>> {
    let mut address: u64 = 0;
    let mut regions: Vec<(u32, u64)> = Vec::new();
    for _ in 0..MAX_REGIONS {
        match read(address) {
            RegionRead::End => return Some(regions),
            RegionRead::Failed => return None,
            RegionRead::Region {
                address: start,
                size,
                executable_file,
            } => {
                regions.extend(executable_file);
                let next: u64 = start.checked_add(size)?;
                if next <= address {
                    return None;
                }
                address = next;
            }
        }
    }
    None
}

/// Reads the first region of the process `pid` at or above `address`.
fn read_region(pid: libc::pid_t, address: u64) -> RegionRead {
    let Ok(size) = c_int::try_from(size_of::<RegionWithPath>()) else {
        return RegionRead::Failed;
    };
    let mut info = MaybeUninit::<RegionWithPath>::zeroed();
    // SAFETY: `info` has room for one `proc_regionwithpathinfo`, whose size
    // the call gets.
    let written: c_int = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDREGIONPATHINFO,
            address,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written <= 0 {
        // The kernel answers `EINVAL` when no region is at or above the
        // address: the end of the map. Each other error, for example
        // `ESRCH` for a process that exited or `EPERM`, is a failed reading.
        return if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            RegionRead::End
        } else {
            RegionRead::Failed
        };
    }
    if written != size {
        return RegionRead::Failed;
    }
    // SAFETY: the call wrote the whole value, and each field is plain data.
    let info: RegionWithPath = unsafe { info.assume_init() };
    let has_path: bool = info.vnode.vip_path[0][0] != 0;
    let executable_file: Option<(u32, u64)> =
        (has_path && info.region.protection & VM_PROT_EXECUTE != 0).then(|| {
            let stat = &info.vnode.vip_vi.vi_stat;
            (stat.vst_dev, stat.vst_ino)
        });
    RegionRead::Region {
        address: info.region.address,
        size: info.region.size,
        executable_file,
    }
}

/// The device and the inode of each file-backed executable region of the
/// process `pid`, in address sequence. `None` when a reading fails, also
/// in the middle of the walk ([`walk_regions`]).
pub(super) fn executable_regions(pid: libc::pid_t) -> Option<Vec<(u32, u64)>> {
    walk_regions(|address| read_region(pid, address))
}

/// The device and the inode of a file object, as a region reports them.
fn region_identity(object: &FileObjectEvidence) -> (u32, u64) {
    (
        u32::from_ne_bytes(object.device.get().to_ne_bytes()),
        object.inode.get(),
    )
}

/// Whether the executable regions of the suspended process `pid` are the
/// bound file `object` and the dynamic loader only: the first file-backed
/// executable region is `object`, and each other one is `/usr/lib/dyld`.
pub(super) fn main_text_agrees(pid: libc::pid_t, object: &FileObjectEvidence) -> bool {
    let Ok(loader) = std::fs::symlink_metadata(DYLD_PATH) else {
        return false;
    };
    let Some(loader) = super::verify::object_of(&loader).map(|object| region_identity(&object))
    else {
        return false;
    };
    match executable_regions(pid).as_deref() {
        Some([first, rest @ ..]) => {
            *first == region_identity(object) && rest.iter().all(|region| *region == loader)
        }
        _ => false,
    }
}

/// The BSD information of the process `pid`. `None` when it has none.
fn bsd_info(pid: libc::pid_t) -> Option<libc::proc_bsdinfo> {
    let size: c_int = c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    // SAFETY: `info` has room for one `proc_bsdinfo`, whose size the call
    // gets.
    let written: c_int = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // SAFETY: the call wrote the whole value, and each field is plain data.
    (written == size).then(|| unsafe { info.assume_init() })
}

/// The real user of the process `pid`. `None` when it has none.
pub(super) fn owner_of(pid: libc::pid_t) -> Option<u32> {
    bsd_info(pid).map(|info| info.pbi_uid)
}

/// Whether the process `pid` is stopped (`SSTOP`), as a process that
/// `POSIX_SPAWN_START_SUSPENDED` started and that did not resume.
pub(super) fn is_stopped(pid: libc::pid_t) -> bool {
    /// `SSTOP` of `<sys/proc.h>`.
    const SSTOP: u32 = 4;
    bsd_info(pid).is_some_and(|info| info.pbi_status == SSTOP)
}

/// The members of the process group `group`. `None` when the listing is
/// not complete ([`list_complete`]).
pub(super) fn group_members(group: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    list_complete(4096, MAX_PROCESSES, |buffer| {
        let Ok(bytes) = c_int::try_from(size_of_val(buffer)) else {
            return -1;
        };
        // SAFETY: `buffer` is valid for writes of `bytes` bytes, and the
        // call writes at most that many.
        unsafe { libc::proc_listpgrppids(group, buffer.as_mut_ptr().cast(), bytes) }
    })
}

/// The start time of the process `pid`. `None` when it has none.
pub(super) fn start_time(pid: libc::pid_t) -> Option<ProcessStartTime> {
    let info: libc::proc_bsdinfo = bsd_info(pid)?;
    ProcessStartTime::from_timeval(
        info.pbi_start_tvsec,
        u32::try_from(info.pbi_start_tvusec).ok()?,
    )
}

/// The start time and the parent process ID of the process `pid`, from one
/// reading. `None` when the process has none.
pub(super) fn start_time_and_parent(pid: libc::pid_t) -> Option<(ProcessStartTime, libc::pid_t)> {
    let info: libc::proc_bsdinfo = bsd_info(pid)?;
    let started: ProcessStartTime = ProcessStartTime::from_timeval(
        info.pbi_start_tvsec,
        u32::try_from(info.pbi_start_tvusec).ok()?,
    )?;
    Some((started, libc::pid_t::try_from(info.pbi_ppid).ok()?))
}

/// The time of the last start of the system (`kern.boottime`). `None`
/// when the system does not give it.
pub(super) fn boot_time() -> Option<ProcessStartTime> {
    let mut value = MaybeUninit::<libc::timeval>::zeroed();
    let mut size: libc::size_t = size_of::<libc::timeval>();
    let mut name: [c_int; 2] = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    // SAFETY: `name` names two levels, `value` has room for `size` bytes,
    // and the call sets no new value.
    let result: c_int = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            2,
            value.as_mut_ptr().cast(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if result != 0 || size != size_of::<libc::timeval>() {
        return None;
    }
    // SAFETY: the call wrote the whole value, and each field is plain data.
    let value: libc::timeval = unsafe { value.assume_init() };
    ProcessStartTime::from_timeval(
        u64::try_from(value.tv_sec).ok()?,
        u32::try_from(value.tv_usec).ok()?,
    )
}

/// The process IDs of a list call, read until the buffer has room to
/// spare.
///
/// `call` fills the buffer that it gets and returns the number of process
/// IDs that it wrote, or a negative value when it failed. The system writes
/// as many IDs as fit, so a full buffer can hide more processes: the
/// function then reads again with a buffer twice as large, from `initial`
/// up to `max` IDs. Returns `None` when a call fails or when a buffer of
/// `max` IDs is still full: a listing that can be truncated is never a
/// complete result, so a caller cannot conclude from it that no process is
/// left.
pub(super) fn list_complete(
    initial: usize,
    max: usize,
    mut call: impl FnMut(&mut [libc::pid_t]) -> c_int,
) -> Option<Vec<libc::pid_t>> {
    let mut capacity: usize = initial.clamp(1, max.max(1));
    loop {
        let mut buffer: Vec<libc::pid_t> = vec![0; capacity];
        let count: usize = usize::try_from(call(&mut buffer)).ok()?;
        if count < capacity {
            buffer.truncate(count);
            buffer.retain(|pid| *pid > 0);
            return Some(buffer);
        }
        if capacity >= max {
            return None;
        }
        capacity = capacity.saturating_mul(2).min(max);
    }
}

/// The largest number of processes that one reading of the table gives.
const MAX_PROCESSES: usize = 65_536;

/// The children of the process `pid`. `None` when the listing is not
/// complete ([`list_complete`]).
pub(super) fn children(pid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    list_complete(1024, MAX_PROCESSES, |buffer| {
        let Ok(bytes) = c_int::try_from(size_of_val(buffer)) else {
            return -1;
        };
        // SAFETY: `buffer` is valid for writes of `bytes` bytes, and the
        // call writes at most that many.
        unsafe { libc::proc_listchildpids(pid, buffer.as_mut_ptr().cast(), bytes) }
    })
}

/// Each process of the host. `None` when the listing is not complete
/// ([`list_complete`]).
pub(super) fn all_processes() -> Option<Vec<libc::pid_t>> {
    list_complete(16_384, MAX_PROCESSES, |buffer| {
        let Ok(bytes) = c_int::try_from(size_of_val(buffer)) else {
            return -1;
        };
        // SAFETY: `buffer` is valid for writes of `bytes` bytes, and the
        // call writes at most that many.
        unsafe { libc::proc_listallpids(buffer.as_mut_ptr().cast(), bytes) }
    })
}

/// Sends `signal` to the process or the group `target` (a negative value
/// names a group). Returns false when no such process exists (`ESRCH`).
pub(super) fn signal(target: libc::pid_t, signal: c_int) -> bool {
    // SAFETY: `kill` takes no pointer. A caller names only the command, its
    // process group, or a process that it found with the start time of its
    // record, so a signal does not reach an unrelated process.
    let result: c_int = unsafe { libc::kill(target, signal) };
    result == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Whether the process `pid` with the start time `started` lives.
pub(super) fn lives(pid: libc::pid_t, started: ProcessStartTime) -> bool {
    start_time(pid) == Some(started)
}

/// The result of `waitpid` with `WNOHANG` for the child `pid`.
pub(super) enum Wait {
    /// The child runs.
    Running,
    /// The child ended with this status word.
    Ended(c_int),
    /// The call failed.
    Failed,
}

/// Waits for the end of the child `pid` and collects it. The result is
/// ignored: a call that fails has no process to collect.
pub(super) fn wait_blocking(pid: libc::pid_t) {
    let mut status: c_int = 0;
    // SAFETY: `status` is a valid pointer for the call. The call blocks the
    // calling thread only, and collects no process that is not a child.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
}

/// Reads the state of the child `pid` with no wait.
pub(super) fn try_wait(pid: libc::pid_t) -> Wait {
    let mut status: c_int = 0;
    // SAFETY: `status` is a valid pointer for the call.
    match unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) } {
        0 => Wait::Running,
        found if found == pid => Wait::Ended(status),
        _ => Wait::Failed,
    }
}
