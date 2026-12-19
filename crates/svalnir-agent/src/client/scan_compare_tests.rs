use std::path::{Path, PathBuf};

use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::process::Uid;
use svalnir_core::time::WallTime;

use super::{
    CategoriesUnavailable, CategoryChanges, ChildChange, ChildChanges, ChildState,
    ChildrenUnavailable, ComparisonOutcome, EntryContent, EntryUnavailable, NotComparableReason,
    ScanComparison, Side, compare_saved_scans, saved_scan_list,
};
use crate::client::storage::{classifier_context, save_scan};
use crate::scan::{
    CancellationToken, NoObserver, SCAN_RESULT_SCHEMA_VERSION, ScanLimits, ScanRequest, ScanResult,
    WallScanClock, run_scan,
};
use crate::store::{QueryLimit, ScanRecord, Store, StoreOptions};

fn store(state: &Path) -> Store {
    Store::open(&state.join("catalog.sqlite"), &StoreOptions::default()).unwrap()
}

fn scan(root: &Path, id: &str, index: usize, categories: bool) -> ScanResult {
    scan_with_limits(
        root,
        id,
        ScanLimits {
            max_indexed_directories: index,
            ..ScanLimits::default()
        },
        categories,
    )
}

fn scan_with_limits(root: &Path, id: &str, limits: ScanLimits, categories: bool) -> ScanResult {
    let request = ScanRequest {
        scan_id: ScanId::new(id).unwrap(),
        root: LosslessPath::from_path(root).unwrap(),
        limits,
        volume: None,
        categories: categories.then(|| classifier_context(None, Uid::new(501), None)),
        consent: None,
        deferred: Vec::new(),
    };
    run_scan(
        &request,
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap()
}

fn save(store: &mut Store, result: &ScanResult) {
    save_scan(store, result, WallTime::from_unix(1_000, 0).unwrap()).unwrap();
}

fn id(text: &str) -> ScanId {
    ScanId::new(text).unwrap()
}

fn write(path: PathBuf, size: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![7_u8; size]).unwrap();
}

fn rows(comparison: &ScanComparison) -> &[ChildChange] {
    if let ComparisonOutcome::Comparable { children, .. } = &comparison.outcome
        && let ChildChanges::Available { rows, .. } = &**children
    {
        return rows;
    }
    panic!("no child rows: {:?}", comparison.outcome)
}

fn row<'a>(rows: &'a [ChildChange], name: &str) -> &'a ChildChange {
    rows.iter()
        .find(|row| row.name.as_bytes() == name.as_bytes())
        .unwrap_or_else(|| panic!("no row {name}"))
}

#[test]
fn two_scans_give_the_change_of_the_totals_the_categories_and_the_children() {
    let directory = tempfile::tempdir().unwrap();
    let root: PathBuf = directory.path().join("root");
    write(root.join("keep/a.bin"), 1_000);
    write(root.join("gone/b.bin"), 500);
    write(root.join("top.bin"), 300);
    let mut store = store(directory.path());
    let first: ScanResult = scan(&root, "scan_a", 100, true);
    save(&mut store, &first);

    write(root.join("keep/a.bin"), 5_000);
    std::fs::remove_dir_all(root.join("gone")).unwrap();
    write(root.join("new/c.bin"), 2_000);
    write(root.join("top.bin"), 700);
    let second: ScanResult = scan(&root, "scan_b", 100, true);
    save(&mut store, &second);

    let comparison = compare_saved_scans(&store, &id("scan_a"), &id("scan_b")).unwrap();
    let ComparisonOutcome::Comparable {
        totals,
        categories,
        children,
    } = &comparison.outcome
    else {
        panic!("not comparable: {:?}", comparison.outcome);
    };
    assert_eq!(totals.before.logical_bytes, first.totals.logical_bytes);
    assert_eq!(totals.after.logical_bytes, second.totals.logical_bytes);
    assert_eq!(
        totals.change.allocated_bytes.get(),
        i128::from(second.totals.allocated_bytes.get())
            - i128::from(first.totals.allocated_bytes.get())
    );

    let CategoryChanges::Available {
        rows: categories, ..
    } = categories
    else {
        panic!("no categories: {categories:?}");
    };
    let sum: i128 = categories
        .iter()
        .map(|row| row.figures.change.allocated_bytes.get())
        .sum();
    assert_eq!(sum, totals.change.allocated_bytes.get());
    let logical: i128 = categories
        .iter()
        .map(|row| row.figures.change.logical_bytes.get())
        .sum();
    assert_eq!(logical, totals.change.logical_bytes.get());

    let ChildChanges::Available { root_files, .. } = &**children else {
        panic!("no children");
    };
    assert_eq!(root_files.change.logical_bytes.get(), 400);
    assert_eq!(root_files.change.entries, 0);
    let rows = rows(&comparison);
    assert_eq!(rows.len(), 3);
    let keep = row(rows, "keep");
    assert_eq!(keep.state, ChildState::Changed);
    assert_eq!(keep.change.unwrap().logical_bytes.get(), 4_000);
    let gone = row(rows, "gone");
    assert_eq!(gone.state, ChildState::Removed);
    assert!(gone.after.is_none());
    assert_eq!(
        gone.change.unwrap().logical_bytes.get(),
        -i128::from(gone.before.unwrap().figures.logical_bytes.get())
    );
    assert!(gone.before.unwrap().figures.logical_bytes.get() >= 500);
    let new = row(rows, "new");
    assert_eq!(new.state, ChildState::Added);
    assert!(new.change.unwrap().logical_bytes.get() >= 2_000);
    let sizes: Vec<u128> = rows
        .iter()
        .map(|row| row.change.unwrap().allocated_bytes.get().unsigned_abs())
        .collect();
    assert!(sizes.windows(2).all(|pair| pair[0] >= pair[1]), "{sizes:?}");

    assert_eq!(
        comparison.before.as_ref().unwrap().scan_id.as_str(),
        "scan_a"
    );
    let EntryContent::Available { coverage, .. } = &comparison.after.as_ref().unwrap().content
    else {
        panic!("no content");
    };
    assert_eq!(coverage, &second.coverage);
}

#[test]
fn a_child_outside_the_index_bound_is_not_in_the_index_and_has_no_change() {
    let directory = tempfile::tempdir().unwrap();
    let root: PathBuf = directory.path().join("root");
    write(root.join("large/a.bin"), 50_000);
    write(root.join("small/b.bin"), 10);
    let mut store = store(directory.path());
    save(&mut store, &scan(&root, "scan_bound", 2, false));
    save(&mut store, &scan(&root, "scan_full", 100, true));
    let comparison = compare_saved_scans(&store, &id("scan_bound"), &id("scan_full")).unwrap();
    let rows = rows(&comparison);
    let small = row(rows, "small");
    assert_eq!(small.state, ChildState::NotInBeforeIndex);
    assert!(small.before.is_none());
    assert!(small.change.is_none());
    assert_eq!(row(rows, "large").state, ChildState::Changed);
    let ComparisonOutcome::Comparable { categories, .. } = &comparison.outcome else {
        panic!("not comparable");
    };
    assert_eq!(
        *categories,
        CategoryChanges::Unavailable {
            cause: CategoriesUnavailable::NoCategories,
            scans: vec![Side::Before],
        }
    );

    save(&mut store, &scan(&root, "scan_no_index", 0, true));
    let comparison = compare_saved_scans(&store, &id("scan_full"), &id("scan_no_index")).unwrap();
    let ComparisonOutcome::Comparable { children, .. } = &comparison.outcome else {
        panic!("not comparable");
    };
    assert_eq!(
        **children,
        ChildChanges::Unavailable {
            cause: ChildrenUnavailable::NoIndex,
            scans: vec![Side::After],
        }
    );
}

#[test]
fn scans_of_different_roots_an_unreadable_record_and_a_missing_scan_are_not_comparable() {
    let directory = tempfile::tempdir().unwrap();
    let first: PathBuf = directory.path().join("first");
    let second: PathBuf = directory.path().join("second");
    write(first.join("a.bin"), 10);
    write(second.join("a.bin"), 10);
    let mut store = store(directory.path());
    save(&mut store, &scan(&first, "scan_first", 100, true));
    save(&mut store, &scan(&second, "scan_second", 100, true));
    let mut old: ScanResult = scan(&first, "scan_old", 100, true);
    old.schema_version = SCAN_RESULT_SCHEMA_VERSION - 1;
    store
        .insert_scan(&ScanRecord {
            scan_id: id("scan_old"),
            root: LosslessPath::from_path(&first).unwrap(),
            started_at: WallTime::from_unix(10, 0).unwrap(),
            finished_at: WallTime::from_unix(11, 0).unwrap(),
            result_json: serde_json::to_string(&old).unwrap(),
        })
        .unwrap();

    let outcome = |a: &str, b: &str| compare_saved_scans(&store, &id(a), &id(b)).unwrap();
    let roots = outcome("scan_first", "scan_second");
    assert_eq!(
        roots.outcome,
        ComparisonOutcome::NotComparable {
            reason: NotComparableReason::DifferentRoots,
            scans: Vec::new(),
        }
    );
    assert!(roots.before.is_some() && roots.after.is_some());
    let unreadable = outcome("scan_first", "scan_old");
    assert_eq!(
        unreadable.outcome,
        ComparisonOutcome::NotComparable {
            reason: NotComparableReason::UnreadableRecord,
            scans: vec![Side::After],
        }
    );
    assert_eq!(
        unreadable.after.unwrap().content,
        EntryContent::Unavailable {
            cause: EntryUnavailable::UnreadableRecord
        }
    );
    let missing = outcome("scan_none", "scan_first");
    assert_eq!(
        missing.outcome,
        ComparisonOutcome::NotComparable {
            reason: NotComparableReason::ScanNotFound,
            scans: vec![Side::Before],
        }
    );
    assert!(missing.before.is_none());

    let list = saved_scan_list(&store, QueryLimit::new(2).unwrap()).unwrap();
    assert_eq!(
        list.iter()
            .map(|entry| entry.scan_id.as_str())
            .collect::<Vec<_>>(),
        ["scan_second", "scan_first"]
    );
    let all = saved_scan_list(&store, QueryLimit::new(20).unwrap()).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[2].scan_id.as_str(), "scan_old");
    assert!(matches!(all[2].content, EntryContent::Unavailable { .. }));
    assert!(matches!(all[0].content, EntryContent::Available { .. }));
}

#[test]
fn a_limit_cannot_turn_unvisited_children_into_removals_or_additions() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    write(root.join("one/a"), 42);
    write(root.join("two/b"), 57);
    let mut store = store(directory.path());
    save(&mut store, &scan(&root, "scan_full", 100, true));
    let partial = scan_with_limits(
        &root,
        "scan_partial",
        ScanLimits {
            max_entries: svalnir_core::quantity::EntryCount::new(1),
            max_indexed_directories: 100,
            ..ScanLimits::default()
        },
        true,
    );
    assert!(partial.index[0].partial);
    save(&mut store, &partial);
    for (a, b, side) in [
        ("scan_partial", "scan_full", Side::Before),
        ("scan_full", "scan_partial", Side::After),
    ] {
        let diff = compare_saved_scans(&store, &id(a), &id(b)).unwrap();
        assert_eq!(
            diff.outcome,
            ComparisonOutcome::NotComparable {
                reason: NotComparableReason::IncompleteCoverage,
                scans: vec![side],
            }
        );
    }
}

#[test]
fn replacing_a_directory_at_the_same_path_breaks_the_series() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("root");
    write(root.join("one/a"), 42);
    let mut store = store(directory.path());
    save(&mut store, &scan(&root, "scan_before", 100, true));
    std::fs::rename(&root, directory.path().join("old")).unwrap();
    write(root.join("two/b"), 57);
    save(&mut store, &scan(&root, "scan_after", 100, true));
    let diff = compare_saved_scans(&store, &id("scan_before"), &id("scan_after")).unwrap();
    assert_eq!(
        diff.outcome,
        ComparisonOutcome::NotComparable {
            reason: NotComparableReason::DifferentRootIdentity,
            scans: vec![],
        }
    );
}
