//! One measured scan of a tree, and the parity of two scan methods.
//!
//! A measurement gives the duration on a monotonic clock, the calls of the
//! scanner that the observer of the scan counts, the system calls of the
//! process from the kernel (`task_info` with `TASK_EVENTS_INFO` on macOS),
//! and the result digest of [`svalnir_agent::scan::result_digest`]. A
//! measurement is a characterization: it has no limit and does not pass or
//! fail (`docs/VALIDATION.md` section 10).

use std::io;
use std::path::Path;
use std::time::Instant;

use serde::Serialize;
use svalnir_agent::rules::projects::storage_layouts;
use svalnir_agent::scan::{
    CancellationToken, DirectoryListing, EntryRecord, ScanClock, ScanError, ScanLimits,
    ScanObserver, ScanRequest, ScanResult, ScanTimestamp, result_digest, run_scan_with_listing,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::ClassifierContext;

/// A scan method that the benchmark and the parity tool can run. The
/// parity tool compares the digests of two methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMethod {
    /// The scanner of `svalnir-agent` with the listing `readdir` and one
    /// `fstatat` for each name.
    Fstatat,
    /// The scanner of `svalnir-agent` with the listing `getattrlistbulk`
    /// (the default of the scanner), and `fstatat` only for an entry that a
    /// batch does not describe exactly.
    Bulk,
    /// The listing of [`ScanMethod::Bulk`] with [`PARALLEL_WORKERS`]
    /// workers: a pool measures each listing batch, and the scan thread
    /// keeps the traversal and the aggregation.
    Parallel,
}

/// The worker count of [`ScanMethod::Parallel`].
pub const PARALLEL_WORKERS: u32 = 4;

impl ScanMethod {
    /// Each method, in a fixed sequence.
    pub const ALL: [Self; 3] = [Self::Fstatat, Self::Bulk, Self::Parallel];

    /// The stable name of the method.
    pub fn name(self) -> &'static str {
        match self {
            Self::Fstatat => "fstatat",
            Self::Bulk => "bulk",
            Self::Parallel => "parallel",
        }
    }

    /// The listing of the scanner for the method.
    pub fn listing(self) -> DirectoryListing {
        match self {
            Self::Fstatat => DirectoryListing::Readdir,
            Self::Bulk | Self::Parallel => DirectoryListing::Bulk,
        }
    }

    /// The worker count of the scanner for the method.
    pub fn workers(self) -> u32 {
        match self {
            Self::Fstatat | Self::Bulk => 1,
            Self::Parallel => PARALLEL_WORKERS,
        }
    }

    /// The method with the stable name `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }
}

/// The calls of the scanner that the observer of the scan counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ScannerCalls {
    /// The directories that the scan opened, with the root. Each is one
    /// `openat`, one `fstat`, and one `fdopendir`.
    pub directories_opened: u64,
    /// The names that `readdir` gave. Each is one `fstatat`.
    pub names_listed: u64,
    /// The names that the scan measured and counted.
    pub entries_measured: u64,
}

impl ScanObserver for ScannerCalls {
    fn directory_opened(&mut self, _path: &Path) {
        self.directories_opened += 1;
    }

    fn entry_listed(&mut self, _path: &Path) {
        self.names_listed += 1;
    }

    fn entry_measured(&mut self, _entry: &EntryRecord<'_>) {
        self.entries_measured += 1;
    }
}

/// The system calls of the process during the scan, from the kernel. The
/// counts include each thread of the process; the benchmark runs no other
/// work during a scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SystemCalls {
    /// BSD system calls (`syscalls_unix`). `None` when the system gives no
    /// count.
    pub unix: Option<u64>,
    /// Mach traps (`syscalls_mach`). `None` when the system gives no count.
    pub mach: Option<u64>,
}

/// The event counters of the process.
#[derive(Debug, Clone, Copy)]
struct TaskEvents {
    unix: u64,
    mach: u64,
}

/// `struct task_events_info` of `<mach/task_info.h>`. The `libc` crate does
/// not have it.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default)]
struct TaskEventsInfo {
    faults: libc::integer_t,
    pageins: libc::integer_t,
    cow_faults: libc::integer_t,
    messages_sent: libc::integer_t,
    messages_received: libc::integer_t,
    syscalls_mach: libc::integer_t,
    syscalls_unix: libc::integer_t,
    csw: libc::integer_t,
}

/// `TASK_EVENTS_INFO` of `<mach/task_info.h>`.
#[cfg(target_os = "macos")]
const TASK_EVENTS_INFO: libc::task_flavor_t = 2;

#[cfg(target_os = "macos")]
fn task_events() -> Option<TaskEvents> {
    let mut info = TaskEventsInfo::default();
    let words: usize = size_of::<TaskEventsInfo>() / size_of::<libc::integer_t>();
    let mut count: libc::mach_msg_type_number_t = u32::try_from(words).ok()?;
    #[expect(
        deprecated,
        reason = "the `libc` crate points to another crate for Mach calls; this one call does not need it"
    )]
    // SAFETY: `mach_task_self` reads the port of this task, which is valid
    // for the life of the process.
    let task: libc::mach_port_t = unsafe { libc::mach_task_self() };
    // SAFETY: `info` is a `repr(C)` structure of `count` integers, valid for
    // a write for the call, and the call keeps no pointer after it returns.
    let status: libc::kern_return_t = unsafe {
        libc::task_info(
            task,
            TASK_EVENTS_INFO,
            (&raw mut info).cast::<libc::integer_t>(),
            &raw mut count,
        )
    };
    if status != libc::KERN_SUCCESS {
        return None;
    }
    // The kernel keeps 32-bit counters, which can wrap in a long process;
    // the counter is read as an unsigned value.
    Some(TaskEvents {
        unix: u64::from(info.syscalls_unix.cast_unsigned()),
        mach: u64::from(info.syscalls_mach.cast_unsigned()),
    })
}

#[cfg(not(target_os = "macos"))]
fn task_events() -> Option<TaskEvents> {
    None
}

/// The difference of a 32-bit counter of the kernel, with one wrap.
fn counter_delta(before: u64, after: u64) -> u64 {
    if after >= before {
        after - before
    } else {
        after + (1_u64 << 32) - before
    }
}

/// The scan clock of the benchmark. The digest binds no time, so the
/// clock gives none.
#[derive(Debug, Clone, Copy)]
struct NoClock;

impl ScanClock for NoClock {
    fn now(&self) -> ScanTimestamp {
        ScanTimestamp::default()
    }
}

/// One measured scan.
#[derive(Debug, Clone, Serialize)]
pub struct Measurement {
    /// The method.
    pub method: ScanMethod,
    /// The duration of the scan call on the monotonic clock of the process.
    pub elapsed_ns: u64,
    /// The calls of the scanner.
    pub scanner_calls: ScannerCalls,
    /// The system calls of the process during the scan.
    pub system_calls: SystemCalls,
    /// The result digest.
    pub digest: String,
    /// The coverage of the result.
    pub coverage: Coverage,
    /// The counted names.
    pub entries: EntryCount,
    /// The logical size of the counted objects.
    pub logical_bytes: Bytes,
    /// The allocated size of the counted objects.
    pub allocated_bytes: Bytes,
    /// The number of regions that the totals do not cover.
    pub regions: usize,
    /// Whether the scan has category totals and, for each measure, their
    /// sum is the scan total. The scan checks this itself and makes the
    /// totals unavailable when a sum differs.
    pub category_sums_equal: bool,
}

/// Why a measurement failed.
#[derive(Debug)]
pub enum MeasureError {
    /// The root path is not valid.
    Path,
    /// The scan did not start.
    Scan(ScanError),
    /// The digest could not be made.
    Digest(serde_json::Error),
}

impl std::fmt::Display for MeasureError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path => formatter.write_str("the root path is not valid"),
            Self::Scan(error) => write!(formatter, "the scan did not start: {error}"),
            Self::Digest(error) => write!(formatter, "the digest failed: {error}"),
        }
    }
}

impl std::error::Error for MeasureError {}

impl From<MeasureError> for io::Error {
    fn from(error: MeasureError) -> Self {
        Self::other(error.to_string())
    }
}

/// Runs `method` on the tree at `root` one time and measures it.
///
/// # Errors
///
/// Returns a [`MeasureError`] when the scan does not start or the digest
/// cannot be made.
pub fn measure(method: ScanMethod, root: &Path) -> Result<Measurement, MeasureError> {
    let request: ScanRequest = bench_request(root)?;
    let mut calls = ScannerCalls::default();
    let before: Option<TaskEvents> = task_events();
    let started: Instant = Instant::now();
    let result: ScanResult = run_method(method, &request, &CancellationToken::new(), &mut calls)
        .map_err(MeasureError::Scan)?;
    let elapsed_ns: u64 = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let after: Option<TaskEvents> = task_events();
    let system_calls: SystemCalls = match (before, after) {
        (Some(before), Some(after)) => SystemCalls {
            unix: Some(counter_delta(before.unix, after.unix)),
            mach: Some(counter_delta(before.mach, after.mach)),
        },
        _ => SystemCalls::default(),
    };
    let digest: String = result_digest(&result)
        .map_err(MeasureError::Digest)?
        .as_str()
        .to_owned();
    Ok(Measurement {
        method,
        elapsed_ns,
        scanner_calls: calls,
        system_calls,
        digest,
        coverage: result.coverage.clone(),
        entries: result.totals.entries,
        logical_bytes: result.totals.logical_bytes,
        allocated_bytes: result.totals.allocated_bytes,
        regions: result.regions.len(),
        category_sums_equal: category_sums_equal(&result),
    })
}

/// The scan request of the benchmark for the tree at `root`: the default
/// limits, and the root as the home directory of the classifier, so that
/// each object has a category and the layouts of the rule apply. The
/// fixture is not below the home directory of the user, so the request has
/// no consent gate.
///
/// # Errors
///
/// Returns [`MeasureError::Path`] for a root that is not a valid path.
pub fn bench_request(root: &Path) -> Result<ScanRequest, MeasureError> {
    Ok(ScanRequest {
        scan_id: ScanId::new("scan_bench").map_err(|_| MeasureError::Path)?,
        root: LosslessPath::from_path(root).map_err(|_| MeasureError::Path)?,
        limits: ScanLimits::default(),
        volume: None,
        categories: Some(ClassifierContext {
            home: LosslessPath::from_path(root).ok(),
            user: None,
            search_roots: Vec::new(),
            layouts: storage_layouts(&[]),
        }),
        consent: None,
        deferred: Vec::new(),
    })
}

/// Runs `request` with `method`. The clock gives no time: the digest binds
/// none.
///
/// # Errors
///
/// Returns the [`ScanError`] of a scan that did not start.
pub fn run_method(
    method: ScanMethod,
    request: &ScanRequest,
    cancel: &CancellationToken,
    observer: &mut dyn ScanObserver,
) -> Result<ScanResult, ScanError> {
    let request = ScanRequest {
        limits: ScanLimits {
            workers: method.workers(),
            ..request.limits
        },
        ..request.clone()
    };
    run_scan_with_listing(&request, method.listing(), cancel, &NoClock, observer)
}

/// Whether the result has category totals whose sums are the scan totals.
fn category_sums_equal(result: &ScanResult) -> bool {
    let Some(totals) = result.categories.totals() else {
        return false;
    };
    let sum = |measure: &dyn Fn(&svalnir_agent::scan::CategoryTotal) -> u64| -> u128 {
        totals.iter().map(|total| u128::from(measure(total))).sum()
    };
    sum(&|total| total.logical_bytes.get()) == u128::from(result.totals.logical_bytes.get())
        && sum(&|total| total.allocated_bytes.get())
            == u128::from(result.totals.allocated_bytes.get())
        && sum(&|total| total.entries.get()) == u128::from(result.totals.entries.get())
}

/// The comparison of two scan methods on one tree.
#[derive(Debug, Clone, Serialize)]
pub struct Parity {
    /// The measurement of the first method.
    pub first: Measurement,
    /// The measurement of the second method.
    pub second: Measurement,
    /// Whether the two digests are equal.
    pub equal: bool,
}

/// Runs the two methods on the tree at `root` and compares their digests.
///
/// # Errors
///
/// Returns the error of the first measurement that failed.
pub fn parity(first: ScanMethod, second: ScanMethod, root: &Path) -> Result<Parity, MeasureError> {
    let first: Measurement = measure(first, root)?;
    let second: Measurement = measure(second, root)?;
    let equal: bool = first.digest == second.digest;
    Ok(Parity {
        first,
        second,
        equal,
    })
}

#[cfg(test)]
mod tests {
    use super::{ScanMethod, counter_delta, measure, parity};
    use crate::fixture::{Fixture, FixtureSpec};

    fn spec(seed: u64) -> FixtureSpec {
        FixtureSpec {
            seed,
            files: 300,
            files_per_folder: 20,
            fan_out: 4,
            hard_link_per_mille: 50,
            symlinks: 12,
            clones: 6,
            unreadable_folder: true,
            max_file_bytes: 128 * 1024,
        }
    }

    #[test]
    fn the_method_names_are_stable() {
        assert_eq!(ScanMethod::parse("fstatat"), Some(ScanMethod::Fstatat));
        assert_eq!(ScanMethod::parse("bulk"), Some(ScanMethod::Bulk));
        assert_eq!(ScanMethod::parse("readdir"), None);
    }

    #[test]
    fn a_wrapped_counter_gives_the_difference() {
        assert_eq!(counter_delta(10, 25), 15);
        assert_eq!(counter_delta(u64::from(u32::MAX) - 1, 3), 5);
    }

    #[test]
    fn the_same_seed_gives_the_same_digest_in_two_fixtures() {
        let parent = tempfile::tempdir().unwrap();
        let first = Fixture::generate(&spec(42), parent.path()).unwrap();
        let second = Fixture::generate(&spec(42), parent.path()).unwrap();
        let a = measure(ScanMethod::Fstatat, first.root()).unwrap();
        let b = measure(ScanMethod::Fstatat, second.root()).unwrap();
        assert_eq!(a.digest, b.digest);
        assert_eq!(a.entries, b.entries);
        assert!(a.category_sums_equal && b.category_sums_equal);
        assert!(a.scanner_calls.names_listed >= a.entries.get());
    }

    #[test]
    fn another_seed_gives_another_digest() {
        let parent = tempfile::tempdir().unwrap();
        let first = Fixture::generate(&spec(1), parent.path()).unwrap();
        let second = Fixture::generate(&spec(2), parent.path()).unwrap();
        let a = measure(ScanMethod::Fstatat, first.root()).unwrap();
        let b = measure(ScanMethod::Fstatat, second.root()).unwrap();
        assert_ne!(a.digest, b.digest);
        assert!(a.category_sums_equal && b.category_sums_equal);
    }

    #[test]
    fn the_unreadable_folder_is_a_region_for_a_user_without_privilege() {
        // SAFETY: `geteuid` has no precondition.
        let root_user: bool = unsafe { libc::geteuid() } == 0;
        let parent = tempfile::tempdir().unwrap();
        let fixture = Fixture::generate(&spec(3), parent.path()).unwrap();
        let measured = measure(ScanMethod::Fstatat, fixture.root()).unwrap();
        if !root_user {
            assert_eq!(measured.regions, 1);
        }
    }

    #[test]
    fn the_three_methods_have_equal_digests_on_fixtures_of_each_shape() {
        let parent = tempfile::tempdir().unwrap();
        let shapes: [FixtureSpec; 4] = [
            spec(7),
            FixtureSpec {
                files: 600,
                files_per_folder: 300,
                fan_out: 2,
                hard_link_per_mille: 200,
                ..spec(8)
            },
            FixtureSpec {
                files: 400,
                files_per_folder: 1,
                fan_out: 3,
                symlinks: 40,
                ..spec(9)
            },
            FixtureSpec {
                clones: 0,
                unreadable_folder: false,
                hard_link_per_mille: 0,
                ..spec(10)
            },
        ];
        for shape in shapes {
            let fixture = Fixture::generate(&shape, parent.path()).unwrap();
            // Two listings, and one and four workers.
            for (first, second) in [
                (ScanMethod::Fstatat, ScanMethod::Bulk),
                (ScanMethod::Bulk, ScanMethod::Parallel),
            ] {
                let result = parity(first, second, fixture.root()).unwrap();
                assert!(result.equal, "{first:?} {second:?} {shape:?}");
                assert_eq!(result.first.entries, result.second.entries);
            }
        }
    }

    #[test]
    fn the_parity_of_one_method_with_itself_is_equal() {
        let parent = tempfile::tempdir().unwrap();
        let fixture = Fixture::generate(&spec(5), parent.path()).unwrap();
        let result = parity(ScanMethod::Fstatat, ScanMethod::Fstatat, fixture.root()).unwrap();
        assert!(result.equal);
    }
}
