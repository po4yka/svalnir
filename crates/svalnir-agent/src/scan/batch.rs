//! The bounded parallel measurement of a scan
//! (`docs/RESOURCE_MODEL.md` section 8, "Parallel measurement").
//!
//! With more than one worker, the scan thread reads a batch of entries from
//! the listing of the current directory, a pool of worker threads measures
//! each entry of the batch relative to the open directory, and the scan
//! thread then examines the entries one at a time in the sequence of the
//! listing. The pool does only the system calls that the scan thread makes
//! for an entry with one worker: `fstatat` for an entry that the listing
//! does not describe exactly, and the private-size attributes of a regular
//! file. The scan thread keeps the traversal, the opening of each
//! directory, and the aggregation, so the result is the result of one
//! worker.
//!
//! Bounds: a batch has at most [`BATCH_ENTRIES`] entries, and the open
//! directories of the scan hold at most [`MAX_PENDING_ENTRIES`] entries of
//! batches at one time. Each worker reads the cancellation token before
//! each entry, and [`measure_batch`] returns only after the pool has ended
//! its work on the batch.

use std::cell::RefCell;
use std::ffi::CStr;
use std::io;
use std::os::fd::BorrowedFd;

use rayon::ThreadPool;
use rayon::iter::{IntoParallelRefMutIterator as _, ParallelIterator as _};
use svalnir_core::file::DeviceNumber;

use super::control::CancellationToken;
use super::model::{EntryKind, MAX_SCAN_WORKERS};
use super::native::{self, PrivateAttributes, RawMetadata};
use super::private::is_unsupported_request;

/// The most entries of one batch.
pub(super) const BATCH_ENTRIES: usize = 64;

/// The most entries of batches that the open directories of a scan hold
/// at one time.
pub(super) const MAX_PENDING_ENTRIES: usize = 4_096;

/// The smallest batch that the pool measures. A smaller batch is measured
/// on the scan thread, where the pool would add more time than it saves.
const MIN_POOL_BATCH: usize = 4;

/// The private-size attributes of a regular file, read by a worker.
#[derive(Debug)]
pub(super) struct Probe {
    /// Whether the request of `result` had `ATTR_CMNEXT_CLONE_REFCNT`.
    pub(super) asked_clone_count: bool,
    /// Whether the kernel refused the first request, which had
    /// `ATTR_CMNEXT_CLONE_REFCNT`; `result` is then the answer to the
    /// request without it.
    pub(super) refused_clone_count: bool,
    pub(super) result: io::Result<PrivateAttributes>,
}

/// One entry of a batch.
#[derive(Debug)]
pub(super) struct Prepared {
    /// The name, with its NUL terminator.
    pub(super) name: Vec<u8>,
    /// The metadata of the listing, when it is exactly the metadata of
    /// `fstatat`.
    pub(super) listed: Option<RawMetadata>,
    /// The result of `fstatat` for an entry whose metadata the scan thread
    /// does not take from the listing. `None` when the listing describes
    /// the entry, or when the batch was cancelled before the entry.
    pub(super) stat: Option<io::Result<RawMetadata>>,
    /// The private-size attributes of a regular file, when the batch asked
    /// for them.
    pub(super) probe: Option<Probe>,
}

impl Prepared {
    /// An entry that the listing gave and that no worker measured yet.
    pub(super) fn listed(name: Vec<u8>, listed: Option<RawMetadata>) -> Self {
        Self {
            name,
            listed,
            stat: None,
            probe: None,
        }
    }
}

/// What the workers measure for each entry of a batch.
#[derive(Debug, Clone, Copy)]
pub(super) struct BatchPlan {
    /// The device of the scan root. The scan thread takes the metadata of
    /// the listing only for an entry on this device.
    pub(super) root_device: DeviceNumber,
    /// `None` when the private allocated bytes are not available, so the
    /// scan reads no private-size attributes; else whether the request has
    /// `ATTR_CMNEXT_CLONE_REFCNT`.
    pub(super) probe: Option<bool>,
}

/// The batch state of a scan.
#[derive(Debug)]
pub(super) struct Batches {
    /// The pool that measures the batches; `None` with one worker.
    pub(super) pool: Option<ThreadPool>,
    /// The entries of batches that the open directories hold.
    pub(super) pending: usize,
    /// The `fstatat` result of the current name from its batch.
    pub(super) stat: Option<io::Result<RawMetadata>>,
    /// The private-size attributes of the current name from its batch.
    pub(super) probe: Option<Probe>,
}

impl Batches {
    /// The state of a scan with `workers` workers.
    pub(super) fn new(workers: u32) -> Self {
        Self {
            pool: scan_pool(workers),
            pending: 0,
            stat: None,
            probe: None,
        }
    }
}

thread_local! {
    /// The guard of the materialization policy of a pool thread, which
    /// lives as long as the thread.
    static POOL_THREAD_POLICY: RefCell<Option<native::MaterializationOff>> =
        const { RefCell::new(None) };
}

/// Makes the pool of a scan with `workers` workers, or `None` for one
/// worker or when the system does not start the threads; the scan then
/// measures each entry on its own thread, with the same result. Each
/// thread of the pool turns off the materialization of dataless files for
/// itself, as the scan thread does, for the life of the thread: the pool
/// ends with the scan.
pub(super) fn scan_pool(workers: u32) -> Option<ThreadPool> {
    let workers: u32 = workers.clamp(1, MAX_SCAN_WORKERS);
    if workers == 1 {
        return None;
    }
    rayon::ThreadPoolBuilder::new()
        .num_threads(usize::try_from(workers).ok()?)
        .thread_name(|index| format!("svalnir-scan-{index}"))
        .start_handler(|_| {
            POOL_THREAD_POLICY.with(|guard| {
                *guard.borrow_mut() = Some(native::MaterializationOff::for_this_thread());
            });
        })
        .build()
        .ok()
}

/// Measures each entry of `entries` relative to the open directory
/// `parent`: on the pool when there is one and the batch is large enough,
/// else on the calling thread. An entry after a cancellation is not
/// measured; the scan thread then stops before it.
pub(super) fn measure_batch(
    pool: Option<&ThreadPool>,
    parent: BorrowedFd<'_>,
    plan: BatchPlan,
    entries: &mut [Prepared],
    cancel: &CancellationToken,
) {
    let measure = |entry: &mut Prepared| {
        if !cancel.is_cancelled() {
            measure_entry(parent, plan, entry);
        }
    };
    match pool {
        Some(pool) if entries.len() >= MIN_POOL_BATCH => {
            pool.install(|| entries.par_iter_mut().for_each(measure));
        }
        _ => entries.iter_mut().for_each(measure),
    }
}

/// Makes for one entry the calls that the scan thread makes with one
/// worker, in the same way (`stat_current` and `query_private` of the
/// walker).
fn measure_entry(parent: BorrowedFd<'_>, plan: BatchPlan, entry: &mut Prepared) {
    let Ok(name) = CStr::from_bytes_with_nul(&entry.name) else {
        // The scan thread reports the name.
        return;
    };
    let metadata: RawMetadata = match entry.listed {
        Some(metadata) if metadata.device == Some(plan.root_device) => metadata,
        _ => {
            let stat: io::Result<RawMetadata> = native::stat_child(parent, name);
            let measured: Option<RawMetadata> = stat.as_ref().ok().copied();
            entry.stat = Some(stat);
            match measured {
                Some(metadata) => metadata,
                None => return,
            }
        }
    };
    let Some(with_clone_count) = plan.probe else {
        return;
    };
    if metadata.kind != EntryKind::File
        || metadata.dataless
        || metadata.device != Some(plan.root_device)
    {
        return;
    }
    entry.probe = Some(
        match native::private_attributes(parent, name, with_clone_count) {
            Err(error) if with_clone_count && is_unsupported_request(&error) => Probe {
                asked_clone_count: false,
                refused_clone_count: true,
                result: native::private_attributes(parent, name, false),
            },
            result => Probe {
                asked_clone_count: with_clone_count,
                refused_clone_count: false,
                result,
            },
        },
    );
}

/// The count of the measurements of batches that the scan thread used, for
/// a test. The scan thread is the thread of the test.
#[cfg(test)]
pub(super) mod test_support {
    use std::cell::Cell;

    thread_local! {
        /// The `fstatat` results and the private-size attributes that the
        /// scan thread took from a batch.
        pub(in crate::scan) static USED: Cell<u64> = const { Cell::new(0) };
    }

    pub(in crate::scan) fn used() {
        USED.with(|count| count.set(count.get() + 1));
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd as _, OwnedFd};

    use super::*;

    fn directory_with_files(count: usize) -> (tempfile::TempDir, OwnedFd, Vec<Prepared>) {
        let directory = tempfile::tempdir().unwrap();
        let mut entries: Vec<Prepared> = Vec::new();
        for index in 0..count {
            let name = format!("f{index}");
            std::fs::write(directory.path().join(&name), b"data").unwrap();
            let mut bytes: Vec<u8> = name.into_bytes();
            bytes.push(0);
            entries.push(Prepared::listed(bytes, None));
        }
        let descriptor: OwnedFd = std::fs::File::open(directory.path()).unwrap().into();
        (directory, descriptor, entries)
    }

    fn plan(descriptor: &OwnedFd) -> BatchPlan {
        let device = native::stat_descriptor(descriptor.as_fd()).unwrap().device;
        BatchPlan {
            root_device: device.unwrap(),
            probe: Some(true),
        }
    }

    #[test]
    fn a_pool_measures_each_entry_of_a_batch() {
        let (_directory, descriptor, mut entries) = directory_with_files(40);
        let pool = scan_pool(4).unwrap();
        let plan: BatchPlan = plan(&descriptor);
        measure_batch(
            Some(&pool),
            descriptor.as_fd(),
            plan,
            &mut entries,
            &CancellationToken::new(),
        );
        for entry in &entries {
            let metadata: &RawMetadata = entry.stat.as_ref().unwrap().as_ref().unwrap();
            assert_eq!(metadata.kind, EntryKind::File);
            assert!(entry.probe.is_some());
        }
    }

    #[test]
    fn a_worker_measures_no_entry_after_a_cancel() {
        let (_directory, descriptor, mut entries) = directory_with_files(40);
        let pool = scan_pool(4).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let plan: BatchPlan = plan(&descriptor);
        measure_batch(Some(&pool), descriptor.as_fd(), plan, &mut entries, &cancel);
        // The scan thread stops before each of these entries.
        assert!(
            entries
                .iter()
                .all(|entry| entry.stat.is_none() && entry.probe.is_none())
        );
    }
}
