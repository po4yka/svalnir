//! Tests of the directory index (`SCAN-07`) and of the two-phase scan
//! (`SCAN-06`). Each test works in its own temporary directory.

use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::EntryCount;
use svalnir_core::storage::ClassifierContext;

use super::{
    CancellationToken, IndexedDirectory, NoObserver, RegionCause, ScanCompletion, ScanLimits,
    ScanObserver, ScanPhase, ScanRequest, ScanResult, WallScanClock, run_scan,
};

static NEXT_TREE: AtomicU32 = AtomicU32::new(0);

/// A temporary tree that the test owns. `Drop` removes it.
struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new(tag: &str) -> Self {
        let base: PathBuf = std::env::temp_dir().canonicalize().unwrap();
        let root: PathBuf = base.join(format!(
            "svalnir-phase-test-{}-{}-{tag}",
            std::process::id(),
            NEXT_TREE.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root).unwrap();
        let tree = Self { root };
        for (relative, length) in [
            ("Documents/a.txt", 9_000_usize),
            ("Documents/notes/b.txt", 3_000),
            ("Documents/notes/deep/c.txt", 12_000),
            ("Library/Caches/x.bin", 20_000),
            ("Library/Containers/one/Data/d.bin", 40_000),
            ("Library/Containers/one/Data/e.bin", 2_000),
            ("Library/Containers/two/f.bin", 7_000),
            ("Library/Containers/three/empty/.keep", 0),
            ("Library/Containers/loose.plist", 500),
            ("top.bin", 1_000),
        ] {
            let path: PathBuf = tree.root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, vec![b'z'; length]).unwrap();
        }
        tree
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn request(root: &Path, deferred: &[PathBuf], index: usize) -> ScanRequest {
    ScanRequest {
        scan_id: ScanId::new("scan_phase_test").unwrap(),
        root: LosslessPath::from_path(root).unwrap(),
        limits: ScanLimits {
            max_indexed_directories: index,
            ..ScanLimits::default()
        },
        volume: None,
        categories: Some(ClassifierContext {
            home: Some(LosslessPath::from_path(root).unwrap()),
            ..ClassifierContext::default()
        }),
        consent: None,
        deferred: deferred
            .iter()
            .map(|path| LosslessPath::from_path(path).unwrap())
            .collect(),
    }
}

fn scan(request: &ScanRequest, observer: &mut dyn ScanObserver) -> ScanResult {
    run_scan(request, &CancellationToken::new(), &WallScanClock, observer).unwrap()
}

/// The path of each row of an index.
fn index_paths(root: &Path, index: &[IndexedDirectory]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::with_capacity(index.len());
    for row in index {
        let path: PathBuf = match row.parent {
            None => root.to_path_buf(),
            Some(parent) => {
                paths[usize::try_from(parent).unwrap()].join(std::ffi::OsStr::from_bytes(&row.name))
            }
        };
        paths.push(path);
    }
    paths
}

/// The sum of the allocated bytes of the categories of `result`.
fn category_sum(result: &ScanResult) -> u64 {
    result
        .categories
        .totals()
        .expect("the request has a classifier")
        .iter()
        .map(|total| total.allocated_bytes.get())
        .sum()
}

/// Records each provisional result, and can run an action at that time.
#[derive(Default)]
struct Provisional {
    results: Vec<ScanResult>,
    action: Option<Box<dyn FnMut()>>,
}

impl ScanObserver for Provisional {
    fn provisional(&mut self, result: &ScanResult) {
        self.results.push(result.clone());
        if let Some(action) = self.action.as_mut() {
            action();
        }
    }
}

#[test]
fn the_index_totals_of_each_directory_equal_a_scan_of_it() {
    let tree = Tree::new("index");
    let result: ScanResult = scan(&request(&tree.root, &[], 1_000), &mut NoObserver);
    let summary = result.directory_index.unwrap();
    assert_eq!(summary.omitted, EntryCount::ZERO);
    assert_eq!(
        summary.indexed,
        EntryCount::new(u64::try_from(result.index.len()).unwrap())
    );
    // The root and each directory below it.
    assert_eq!(
        result.index.len(),
        usize::try_from(result.totals.directories.get()).unwrap() + 1
    );
    assert_eq!(
        result.index[0].allocated_bytes,
        result.totals.allocated_bytes
    );

    for (row, path) in result
        .index
        .iter()
        .zip(index_paths(&tree.root, &result.index))
    {
        let direct: ScanResult = scan(&request(&path, &[], 0), &mut NoObserver);
        assert_eq!(row.logical_bytes, direct.totals.logical_bytes, "{path:?}");
        assert_eq!(
            row.allocated_bytes, direct.totals.allocated_bytes,
            "{path:?}"
        );
        assert_eq!(row.entries, direct.totals.entries, "{path:?}");
        assert!(!row.partial);
        assert!(row.category.is_some());
    }

    let notes: usize = index_paths(&tree.root, &result.index)
        .iter()
        .position(|path| path == &tree.path("Documents/notes"))
        .unwrap();
    let notes: &IndexedDirectory = &result.index[notes];
    assert_eq!(notes.files, EntryCount::new(1));
    assert_eq!(notes.subdirectories, EntryCount::new(1));
    assert_eq!(notes.file_logical_bytes.get(), 3_000);
    assert!(notes.modified.is_some());
}

#[test]
fn the_index_keeps_the_largest_directories_up_to_the_bound_as_a_tree() {
    let tree = Tree::new("bound");
    let full: ScanResult = scan(&request(&tree.root, &[], 1_000), &mut NoObserver);
    let bounded: ScanResult = scan(&request(&tree.root, &[], 4), &mut NoObserver);
    let summary = bounded.directory_index.unwrap();
    assert_eq!(summary.limit, 4);
    assert_eq!(bounded.index.len(), 4);
    assert_eq!(
        summary.omitted,
        EntryCount::new(u64::try_from(full.index.len() - 4).unwrap())
    );
    assert_eq!(bounded.index[0].parent, None);
    for (position, row) in bounded.index.iter().enumerate().skip(1) {
        assert!(usize::try_from(row.parent.unwrap()).unwrap() < position);
    }
    // The kept rows are the four largest of the full index.
    let mut sizes: Vec<u64> = full
        .index
        .iter()
        .map(|row| row.allocated_bytes.get())
        .collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    let smallest_kept: u64 = bounded
        .index
        .iter()
        .map(|row| row.allocated_bytes.get())
        .min()
        .unwrap();
    assert_eq!(smallest_kept, sizes[3]);
    // A request with no index keeps none.
    let none: ScanResult = scan(&request(&tree.root, &[], 0), &mut NoObserver);
    assert!(none.directory_index.is_none());
    assert_eq!(none.index, []);
}

#[test]
fn a_limit_above_the_bound_is_refused() {
    let tree = Tree::new("limit");
    let mut too_large: ScanRequest = request(&tree.root, &[], 0);
    too_large.limits.max_indexed_directories = super::MAX_INDEXED_DIRECTORIES + 1;
    let error = run_scan(
        &too_large,
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap_err();
    assert!(error.to_string().contains("max_indexed_directories"));
}

#[test]
fn a_two_phase_scan_gives_a_provisional_and_a_final_result_equal_to_one_phase() {
    let tree = Tree::new("two-phase");
    let one_phase: ScanResult = scan(&request(&tree.root, &[], 1_000), &mut NoObserver);
    let mut observer = Provisional::default();
    let two_phase: ScanResult = scan(
        &request(&tree.root, &[tree.path("Library/Containers")], 1_000),
        &mut observer,
    );

    assert_eq!(observer.results.len(), 1);
    let provisional: &ScanResult = &observer.results[0];
    assert_eq!(provisional.phase, ScanPhase::Provisional);
    assert_eq!(provisional.coverage, Coverage::Partial);
    let mut open: Vec<PathBuf> = provisional
        .regions
        .iter()
        .filter(|region| region.cause == RegionCause::Deferred)
        .map(|region| region.path.to_path_buf())
        .collect();
    open.sort();
    assert_eq!(
        open,
        vec![
            tree.path("Library/Containers/one"),
            tree.path("Library/Containers/three"),
            tree.path("Library/Containers/two"),
        ]
    );
    assert!(provisional.totals.allocated_bytes < one_phase.totals.allocated_bytes);
    assert_eq!(
        category_sum(provisional),
        provisional.totals.allocated_bytes.get()
    );
    // The provisional totals have the deferred directory objects, not their
    // content.
    assert_eq!(
        provisional.totals.logical_bytes.get(),
        one_phase.totals.logical_bytes.get() - 49_000
    );

    assert_eq!(two_phase.phase, ScanPhase::Final);
    assert_eq!(two_phase.completion, ScanCompletion::Finished);
    assert_eq!(two_phase.coverage, Coverage::Complete);
    assert_eq!(two_phase.regions, []);
    assert_eq!(two_phase.totals, one_phase.totals);
    assert_eq!(two_phase.categories, one_phase.categories);
    assert_eq!(two_phase.private_allocation, one_phase.private_allocation);
    assert_eq!(two_phase.largest_files, one_phase.largest_files);
    assert_eq!(two_phase.largest_directories, one_phase.largest_directories);
    assert_eq!(two_phase.index, one_phase.index);
    assert_eq!(two_phase.directory_index, one_phase.directory_index);
}

#[test]
fn a_scan_with_no_deferred_directory_has_one_phase() {
    let tree = Tree::new("no-deferred");
    let mut observer = Provisional::default();
    let result: ScanResult = scan(
        &request(&tree.root, &[tree.path("Documents/notes/deep")], 0),
        &mut observer,
    );
    assert_eq!(observer.results, []);
    assert_eq!(result.phase, ScanPhase::Final);
}

#[test]
fn a_cancel_after_the_first_phase_leaves_the_deferred_directories_as_regions() {
    let tree = Tree::new("cancel");
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let mut observer = Provisional {
        results: Vec::new(),
        action: Some(Box::new(move || token.cancel())),
    };
    let result: ScanResult = run_scan(
        &request(&tree.root, &[tree.path("Library/Containers")], 100),
        &cancel,
        &WallScanClock,
        &mut observer,
    )
    .unwrap();
    assert_eq!(observer.results.len(), 1);
    assert_eq!(result.completion, ScanCompletion::Cancelled);
    assert_eq!(result.phase, ScanPhase::Final);
    assert_eq!(result.coverage, Coverage::Partial);
    let cancelled: usize = result
        .regions
        .iter()
        .filter(|region| region.cause == RegionCause::Cancelled)
        .count();
    assert_eq!(cancelled, 3);
    assert!(
        result
            .regions
            .iter()
            .all(|region| region.cause != RegionCause::Deferred)
    );
    // The objects of the deferred directories keep their categories.
    assert_eq!(category_sum(&result), result.totals.allocated_bytes.get());
    // The directories above the deferred ones keep their records.
    assert_eq!(
        result.totals.allocated_bytes,
        result.index[0].allocated_bytes
    );
    assert!(result.index[0].partial);
}

#[test]
fn a_deferred_directory_that_another_object_replaced_is_a_region() {
    let tree = Tree::new("replaced");
    let one: PathBuf = tree.path("Library/Containers/one");
    let moved: PathBuf = tree.path("moved-one");
    let mut observer = Provisional {
        results: Vec::new(),
        action: Some(Box::new({
            let one = one.clone();
            move || {
                fs::rename(&one, &moved).unwrap();
                fs::create_dir(&one).unwrap();
            }
        })),
    };
    let result: ScanResult = scan(
        &request(&tree.root, &[tree.path("Library/Containers")], 0),
        &mut observer,
    );
    assert_eq!(result.completion, ScanCompletion::Finished);
    assert_eq!(result.coverage, Coverage::Partial);
    let replaced: Vec<&super::ScanRegion> = result
        .regions
        .iter()
        .filter(|region| region.cause == RegionCause::IdentityChanged)
        .collect();
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0].path.to_path_buf(), one);
}

#[test]
fn a_two_phase_scan_with_more_workers_equals_one_worker() {
    let tree = Tree::new("workers");
    let deferred: Vec<PathBuf> = vec![tree.path("Library/Containers")];
    let one: ScanResult = scan(&request(&tree.root, &deferred, 100), &mut NoObserver);
    let mut parallel: ScanRequest = request(&tree.root, &deferred, 100);
    parallel.limits.workers = 4;
    let four: ScanResult = scan(&parallel, &mut NoObserver);
    assert_eq!(one.totals, four.totals);
    assert_eq!(one.index, four.index);
    assert_eq!(one.categories, four.categories);
}

#[test]
fn a_hard_link_across_the_deferral_keeps_the_totals_of_one_phase() {
    // The first name of an object with two names can be another one in two
    // phases (`docs/RESOURCE_MODEL.md` section 8, "Two-phase scan"), so only
    // the totals are equal.
    let tree = Tree::new("hard-link");
    fs::hard_link(
        tree.path("Library/Containers/one/Data/d.bin"),
        tree.path("Library/Caches/d-link.bin"),
    )
    .unwrap();
    let one_phase: ScanResult = scan(&request(&tree.root, &[], 0), &mut NoObserver);
    let two_phase: ScanResult = scan(
        &request(&tree.root, &[tree.path("Library/Containers")], 0),
        &mut NoObserver,
    );
    assert_eq!(two_phase.totals, one_phase.totals);
    assert_eq!(two_phase.private_allocation, one_phase.private_allocation);
    assert_eq!(
        category_sum(&two_phase),
        two_phase.totals.allocated_bytes.get()
    );
}

#[test]
fn a_deferred_root_and_a_nested_deferred_folder_equal_one_phase() {
    let tree = Tree::new("nested");
    let one_phase: ScanResult = scan(&request(&tree.root, &[], 100), &mut NoObserver);
    for deferred in [
        vec![tree.root.clone()],
        vec![tree.path("Library"), tree.path("Library/Containers")],
    ] {
        let mut observer = Provisional::default();
        let result: ScanResult = scan(&request(&tree.root, &deferred, 100), &mut observer);
        assert_eq!(observer.results.len(), 1, "{deferred:?}");
        assert_eq!(result.totals, one_phase.totals, "{deferred:?}");
        assert_eq!(result.index, one_phase.index, "{deferred:?}");
        assert_eq!(result.regions, [], "{deferred:?}");
    }
}

#[test]
fn an_entry_limit_in_the_second_phase_stops_with_the_rest_as_regions() {
    let tree = Tree::new("limit-second");
    let full: ScanResult = scan(&request(&tree.root, &[], 0), &mut NoObserver);
    let mut limited: ScanRequest = request(&tree.root, &[tree.path("Library/Containers")], 50);
    // The first phase examines fewer names than the whole tree.
    limited.limits.max_entries = EntryCount::new(full.entries_examined.get() - 3);
    let mut observer = Provisional::default();
    let result: ScanResult = scan(&limited, &mut observer);
    assert_eq!(observer.results.len(), 1);
    assert_eq!(result.completion, ScanCompletion::EntryLimitReached);
    assert_eq!(result.coverage, Coverage::Partial);
    assert!(
        result
            .regions
            .iter()
            .any(|region| region.cause == RegionCause::EntryLimit)
    );
    assert_eq!(
        result.totals.allocated_bytes,
        result.index[0].allocated_bytes
    );
    assert_eq!(category_sum(&result), result.totals.allocated_bytes.get());
}
