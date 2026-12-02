//! Tests of the storage categories of a scan (`docs/RESOURCE_MODEL.md`
//! section 8, "Storage categories").

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::{ClassifierContext, StorageCategory};

use super::{
    CancellationToken, CategoryBreakdown, CategoryTotal, CategoryUnavailable, NoObserver,
    ScanLimits, ScanRequest, ScanResult, WallScanClock, run_scan,
};
use crate::rules::projects::storage_layouts;

/// A fixture home directory in a temporary directory. Drop makes each
/// folder readable again before the temporary directory is deleted.
struct HomeTree {
    _base: tempfile::TempDir,
    home: PathBuf,
    locked: Vec<PathBuf>,
}

impl HomeTree {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let home: PathBuf = base.path().canonicalize().unwrap().join("ada");
        fs::create_dir(&home).unwrap();
        Self {
            _base: base,
            home,
            locked: Vec::new(),
        }
    }

    fn file(&self, relative: &str, length: usize) -> PathBuf {
        let path: PathBuf = self.home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0x61_u8; length]).unwrap();
        path
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path: PathBuf = self.home.join(relative);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn lock(&mut self, relative: &str) {
        let path: PathBuf = self.dir(relative);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        self.locked.push(path);
    }

    fn context(&self) -> ClassifierContext {
        ClassifierContext {
            home: Some(LosslessPath::from_path(&self.home).unwrap()),
            user: Some(Uid::new(501)),
            search_roots: vec![LosslessPath::from_path(&self.home.join("Code")).unwrap()],
            layouts: storage_layouts(&[]),
        }
    }

    fn scan_of(root: &Path, categories: Option<ClassifierContext>) -> ScanResult {
        run_scan(
            &ScanRequest {
                scan_id: ScanId::new("scan_categories").unwrap(),
                root: LosslessPath::from_path(root).unwrap(),
                limits: ScanLimits::default(),
                volume: None,
                categories,
                consent: None,
                deferred: Vec::new(),
            },
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap()
    }
}

impl Drop for HomeTree {
    fn drop(&mut self) {
        for path in &self.locked {
            drop(fs::set_permissions(path, fs::Permissions::from_mode(0o700)));
        }
    }
}

fn totals(result: &ScanResult) -> &[CategoryTotal] {
    result
        .categories
        .totals()
        .expect("the breakdown is available")
}

fn of(result: &ScanResult, category: StorageCategory) -> CategoryTotal {
    totals(result)[category.index()]
}

/// The sum of the category totals is the scan total, for each measure.
fn assert_sums(result: &ScanResult) {
    let rows: &[CategoryTotal] = totals(result);
    assert_eq!(rows.len(), StorageCategory::ALL.len());
    for (row, category) in rows.iter().zip(StorageCategory::ALL) {
        assert_eq!(row.category, category);
    }
    let logical: u64 = rows.iter().map(|row| row.logical_bytes.get()).sum();
    let allocated: u64 = rows.iter().map(|row| row.allocated_bytes.get()).sum();
    let entries: u64 = rows.iter().map(|row| row.entries.get()).sum();
    assert_eq!(logical, result.totals.logical_bytes.get());
    assert_eq!(allocated, result.totals.allocated_bytes.get());
    assert_eq!(entries, result.totals.entries.get());
}

fn fixture() -> HomeTree {
    let home = HomeTree::new();
    home.file("Library/Caches/com.example/blob", 3_000);
    home.file("Library/Containers/com.example/Data/Library/Caches/c", 700);
    home.file("Library/Containers/com.example/Data/settings", 50);
    home.file("Documents/notes.txt", 1_200);
    home.file("Documents/web/package.json", 20);
    home.file("Documents/web/node_modules/react/index.js", 4_000);
    home.file("Documents/web/node_modules/react/node_modules/x/i.js", 90);
    home.file("Downloads/disk.vmdk", 2_500);
    home.file("Pictures/p.jpg", 800);
    home.file("Movies/m.mov", 900);
    home.file("Code/app/src/main.rs", 300);
    home.file(".Trash/old.txt", 120);
    home.file("notes.md", 10);
    symlink("Documents/notes.txt", home.home.join("link-to-notes")).unwrap();
    home
}

#[test]
fn each_counted_object_has_one_category_and_the_sums_are_the_totals() {
    let home = fixture();
    let result = HomeTree::scan_of(&home.home, Some(home.context()));
    assert_eq!(result.coverage, Coverage::Complete);
    assert_sums(&result);
    assert_eq!(
        of(&result, StorageCategory::Caches).logical_bytes,
        Bytes::new(3_700)
    );
    assert_eq!(
        of(&result, StorageCategory::BuildOutput).logical_bytes,
        Bytes::new(4_090)
    );
    assert_eq!(
        of(&result, StorageCategory::ContainerStorage).logical_bytes,
        Bytes::new(2_500)
    );
    assert_eq!(
        of(&result, StorageCategory::Documents).logical_bytes,
        Bytes::new(1_220)
    );
    assert_eq!(
        of(&result, StorageCategory::Applications).logical_bytes,
        Bytes::new(50)
    );
    assert_eq!(
        of(&result, StorageCategory::Pictures).logical_bytes,
        Bytes::new(800)
    );
    assert_eq!(
        of(&result, StorageCategory::Media).logical_bytes,
        Bytes::new(900)
    );
    assert_eq!(
        of(&result, StorageCategory::DeveloperData).logical_bytes,
        Bytes::new(300)
    );
    assert_eq!(
        of(&result, StorageCategory::Trash).logical_bytes,
        Bytes::new(120)
    );
    // `notes.md` and the symbolic link are in no location of the home
    // directory.
    let link_length: u64 = fs::symlink_metadata(home.home.join("link-to-notes"))
        .unwrap()
        .len();
    assert_eq!(
        of(&result, StorageCategory::Other).logical_bytes,
        Bytes::new(10 + link_length)
    );
    assert_eq!(
        of(&result, StorageCategory::System).entries,
        EntryCount::ZERO
    );
}

#[test]
fn the_recognized_locations_name_their_rules_and_a_nested_match_of_one_rule_is_not_repeated() {
    let home = fixture();
    let result = HomeTree::scan_of(&home.home, Some(home.context()));
    let CategoryBreakdown::Available {
        list_version,
        locations,
        locations_omitted,
        ..
    } = &result.categories
    else {
        panic!("the breakdown is not available");
    };
    assert_eq!(*list_version, 1);
    assert_eq!(*locations_omitted, EntryCount::ZERO);
    let rules: Vec<&str> = locations
        .iter()
        .map(|location| location.rule.as_str())
        .collect();
    for expected in [
        "caches.user_library",
        "caches.container_library",
        "applications.containers",
        "documents.documents",
        "build_output.node-modules",
        "container_storage.vmdk",
        "developer_data.search_root",
        "trash.home",
    ] {
        assert!(rules.contains(&expected), "{expected}: {rules:?}");
    }
    let node_modules: Vec<_> = locations
        .iter()
        .filter(|location| location.rule == "build_output.node-modules")
        .collect();
    assert_eq!(node_modules.len(), 1, "{node_modules:?}");
    assert_eq!(node_modules[0].logical_bytes, Bytes::new(4_090));
    assert_eq!(node_modules[0].category, StorageCategory::BuildOutput);
    // The list is largest first.
    let sizes: Vec<Bytes> = locations
        .iter()
        .map(|location| location.allocated_bytes)
        .collect();
    let mut sorted = sizes.clone();
    sorted.sort_by(|left, right| right.cmp(left));
    assert_eq!(sizes, sorted);
}

#[test]
fn the_location_list_is_bounded() {
    let home = fixture();
    let request_limits = ScanLimits {
        max_recognized_locations: 2,
        ..ScanLimits::default()
    };
    let result = run_scan(
        &ScanRequest {
            scan_id: ScanId::new("scan_bounded").unwrap(),
            root: LosslessPath::from_path(&home.home).unwrap(),
            limits: request_limits,
            volume: None,
            categories: Some(home.context()),
            consent: None,
            deferred: Vec::new(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap();
    let CategoryBreakdown::Available {
        locations,
        locations_omitted,
        ..
    } = &result.categories
    else {
        panic!("the breakdown is not available");
    };
    assert_eq!(locations.len(), 2);
    assert!(locations_omitted.get() >= 6, "{locations_omitted}");
    assert_sums(&result);
}

#[test]
fn a_hard_linked_object_is_counted_one_time_and_each_name_is_an_entry() {
    let home = HomeTree::new();
    let first = home.file("Documents/shared.bin", 5_000);
    home.dir("Library/Caches");
    fs::hard_link(&first, home.home.join("Library/Caches/shared.bin")).unwrap();
    let result = HomeTree::scan_of(&home.home, Some(home.context()));
    assert_sums(&result);
    let documents = of(&result, StorageCategory::Documents);
    let caches = of(&result, StorageCategory::Caches);
    // The bytes are in the category of the first name that the scan read.
    assert_eq!(
        documents.logical_bytes.get() + caches.logical_bytes.get(),
        5_000
    );
    assert!(documents.logical_bytes.get() == 5_000 || caches.logical_bytes.get() == 5_000);
    // Each name is an entry of its own category: the folder and the file.
    assert_eq!(documents.entries, EntryCount::new(2));
    assert_eq!(caches.entries, EntryCount::new(2));
}

#[test]
fn a_region_that_the_scan_did_not_measure_has_no_category() {
    // SAFETY: `geteuid` has no precondition.
    if unsafe { libc::geteuid() } == 0 {
        // A process with privilege reads the folder.
        return;
    }
    let mut home = fixture();
    home.file("Documents/private/secret.txt", 9_000);
    home.lock("Documents/private");
    let result = HomeTree::scan_of(&home.home, Some(home.context()));
    assert_eq!(result.coverage, Coverage::Partial);
    assert_sums(&result);
    // The 9,000 bytes below the folder are in no category; the folder
    // object itself is counted, in the category of its path.
    assert_eq!(
        of(&result, StorageCategory::Documents).logical_bytes,
        Bytes::new(1_220)
    );
}

#[test]
fn the_root_is_placed_from_its_path() {
    let home = fixture();
    let root: PathBuf = home.home.join("Library/Caches");
    let result = HomeTree::scan_of(&root, Some(home.context()));
    assert_sums(&result);
    let caches = of(&result, StorageCategory::Caches);
    assert_eq!(caches.logical_bytes, Bytes::new(3_000));
    assert_eq!(caches.allocated_bytes, result.totals.allocated_bytes);
}

#[test]
fn a_root_with_the_name_of_a_layout_uses_the_markers_above_it() {
    let home = fixture();
    let root: PathBuf = home.home.join("Documents/web/node_modules");
    let result = HomeTree::scan_of(&root, Some(home.context()));
    assert_sums(&result);
    assert_eq!(
        of(&result, StorageCategory::BuildOutput).allocated_bytes,
        result.totals.allocated_bytes
    );
}

#[test]
fn a_layout_without_its_marker_is_not_build_output() {
    let home = HomeTree::new();
    home.file("Documents/web/node_modules/react/index.js", 4_000);
    let result = HomeTree::scan_of(&home.home, Some(home.context()));
    assert_sums(&result);
    assert_eq!(
        of(&result, StorageCategory::BuildOutput).entries,
        EntryCount::ZERO
    );
    assert_eq!(
        of(&result, StorageCategory::Documents).logical_bytes,
        Bytes::new(4_000)
    );
}

#[test]
fn a_scan_with_no_context_has_no_categories() {
    let home = fixture();
    let result = HomeTree::scan_of(&home.home, None);
    assert_eq!(
        result.categories,
        CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::NotRequested
        }
    );
    assert!(result.categories.totals().is_none());
    assert_eq!(result.categories.locations().len(), 0);
}

#[test]
fn a_cancelled_scan_has_the_sums_of_its_measured_part() {
    let home = fixture();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let result = run_scan(
        &ScanRequest {
            scan_id: ScanId::new("scan_cancelled").unwrap(),
            root: LosslessPath::from_path(&home.home).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: Some(home.context()),
            consent: None,
            deferred: Vec::new(),
        },
        &cancel,
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(result.coverage, Coverage::Partial);
    assert_sums(&result);
}

#[test]
fn a_location_that_the_scan_did_not_open_has_its_own_allocation_and_partial_coverage() {
    let home = fixture();
    // `Documents/web/node_modules` is at depth 3; a limit of 2 does not open
    // it, so its content is a region.
    let result = run_scan(
        &ScanRequest {
            scan_id: ScanId::new("scan_depth").unwrap(),
            root: LosslessPath::from_path(&home.home).unwrap(),
            limits: ScanLimits {
                max_depth: 2,
                ..ScanLimits::default()
            },
            volume: None,
            categories: Some(home.context()),
            consent: None,
            deferred: Vec::new(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(result.coverage, Coverage::Partial);
    assert_sums(&result);
    let location = result
        .categories
        .locations()
        .iter()
        .find(|location| location.rule == "build_output.node-modules")
        .expect("the unopened layout directory is a location");
    assert_eq!(location.coverage, Coverage::Partial);
    assert_eq!(location.logical_bytes, Bytes::ZERO);
    assert_eq!(location.entries, EntryCount::ZERO);
    let own: u64 = fs::metadata(home.home.join("Documents/web/node_modules"))
        .map(|metadata| std::os::unix::fs::MetadataExt::blocks(&metadata) * 512)
        .unwrap();
    assert_eq!(location.allocated_bytes.get(), own);
}

#[test]
fn a_scan_that_stops_in_the_middle_has_the_sums_of_its_measured_part() {
    let home = fixture();
    for limit in [3, 7, 12, 20] {
        let result = run_scan(
            &ScanRequest {
                scan_id: ScanId::new("scan_entry_limit").unwrap(),
                root: LosslessPath::from_path(&home.home).unwrap(),
                limits: ScanLimits {
                    max_entries: EntryCount::new(limit),
                    ..ScanLimits::default()
                },
                volume: None,
                categories: Some(home.context()),
                consent: None,
                deferred: Vec::new(),
            },
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        assert_eq!(result.coverage, Coverage::Partial, "{limit}");
        assert_sums(&result);
    }
}
