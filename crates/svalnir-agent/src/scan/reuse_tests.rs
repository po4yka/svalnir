use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::ClassifierContext;

use super::{
    BaseChoice, CancellationToken, FullScanReason, IndexBase, IndexReuse, PrivateBytes,
    PrivateSizeUnavailable, ScanBasis, ScanLimits, ScanObserver, ScanRequest, ScanResult,
    WallScanClock, run_scan_with_basis,
};

static NEXT_TREE: AtomicU32 = AtomicU32::new(0);

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let base: PathBuf = std::env::temp_dir().canonicalize().unwrap();
        let root: PathBuf = base.join(format!(
            "svalnir-reuse-test-{}-{}",
            std::process::id(),
            NEXT_TREE.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root).unwrap();
        let tree = Self { root };
        for (relative, length) in [
            ("a/a1/report.pdf", 9_000_usize),
            ("a/a2/notes.txt", 3_000),
            ("b/b1/photo.jpg", 12_000),
            ("b/b2/data.bin", 20_000),
            ("c/c1/c11/movie.mov", 40_000),
            ("deep/l1/l2/l3/l4/l5/l6/song.mp3", 7_000),
            ("deep/l1/l2/l3/l4/other/archive.zip", 5_000),
            ("top.txt", 1_000),
        ] {
            tree.write(relative, length);
        }
        tree
    }

    fn write(&self, relative: &str, length: usize) {
        let path: PathBuf = self.root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![b'z'; length]).unwrap();
    }

    fn path(&self, relative: &str) -> Vec<u8> {
        self.root.join(relative).as_os_str().as_bytes().to_vec()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

#[derive(Default)]
struct Opened(Vec<PathBuf>);

impl ScanObserver for Opened {
    fn directory_opened(&mut self, path: &Path) {
        self.0.push(path.to_path_buf());
    }
}

fn request(root: &Path, categories: ClassifierContext) -> ScanRequest {
    ScanRequest {
        scan_id: ScanId::new("scan_reuse_test").unwrap(),
        root: LosslessPath::from_path(root).unwrap(),
        limits: ScanLimits {
            max_indexed_directories: 1_000,
            kind_files: Some(10),
            ..ScanLimits::default()
        },
        volume: crate::platform::volume::volume_at(root)
            .ok()
            .map(|mounted| mounted.identity),
        categories: Some(categories),
        consent: None,
        deferred: Vec::new(),
    }
}

fn home_context(root: &Path) -> ClassifierContext {
    ClassifierContext {
        home: Some(LosslessPath::from_path(root).unwrap()),
        ..ClassifierContext::default()
    }
}

fn scan(request: &ScanRequest, basis: ScanBasis) -> (ScanResult, Vec<PathBuf>) {
    let mut opened = Opened::default();
    let result = run_scan_with_basis(
        request,
        basis,
        &CancellationToken::new(),
        &WallScanClock,
        &mut opened,
    )
    .unwrap();
    (result, opened.0)
}

fn base(request: &ScanRequest) -> ScanResult {
    let (result, _) = scan(
        request,
        ScanBasis {
            event_id: Some(7),
            base: BaseChoice::NotRequested,
        },
    );
    assert!(result.change_basis.is_some());
    result
}

fn incremental(
    request: &ScanRequest,
    base: ScanResult,
    changed: &[Vec<u8>],
) -> (ScanResult, Vec<PathBuf>) {
    scan(
        request,
        ScanBasis {
            event_id: Some(8),
            base: BaseChoice::Index(Box::new(IndexBase {
                result: base,
                changed: changed.iter().cloned().collect::<BTreeSet<Vec<u8>>>(),
            })),
        },
    )
}

type IndexFigures = (Bytes, Bytes, EntryCount, Option<super::SubtreeSums>);

fn index_totals(result: &ScanResult) -> BTreeMap<Vec<u8>, IndexFigures> {
    let mut paths: Vec<Vec<u8>> = Vec::new();
    let mut totals = BTreeMap::new();
    for row in &result.index {
        let path: Vec<u8> = match row.parent {
            None => b".".to_vec(),
            Some(parent) => {
                let mut path: Vec<u8> = paths[parent as usize].clone();
                path.push(b'/');
                path.extend_from_slice(&row.name);
                path
            }
        };
        totals.insert(
            path.clone(),
            (
                row.logical_bytes,
                row.allocated_bytes,
                row.entries,
                row.sums.clone(),
            ),
        );
        paths.push(path);
    }
    totals
}

fn assert_same_figures(incremental: &ScanResult, full: &ScanResult) {
    assert_eq!(incremental.totals, full.totals);
    assert_eq!(incremental.shared_storage, full.shared_storage);
    assert_eq!(incremental.categories, full.categories);
    assert_eq!(incremental.kinds, full.kinds);
    assert_eq!(incremental.largest_files, full.largest_files);
    assert_eq!(
        incremental
            .largest_directories
            .iter()
            .map(|directory| (&directory.path, directory.allocated_bytes))
            .collect::<Vec<_>>(),
        full.largest_directories
            .iter()
            .map(|directory| (&directory.path, directory.allocated_bytes))
            .collect::<Vec<_>>()
    );
    assert_eq!(incremental.directory_index, full.directory_index);
    assert_eq!(index_totals(incremental), index_totals(full));
    assert_eq!(incremental.coverage, full.coverage);
}

#[test]
fn a_change_in_one_subtree_measures_only_that_subtree_with_the_totals_of_a_full_scan() {
    let tree = Tree::new();
    let request = request(&tree.root, home_context(&tree.root));
    let before: ScanResult = base(&request);
    tree.write("b/b1/new.pdf", 30_000);
    let (result, opened) = incremental(&request, before.clone(), &[tree.path("b/b1")]);
    let (full, all) = scan(&request, ScanBasis::default());

    assert_eq!(
        opened,
        vec![
            tree.root.clone(),
            tree.root.join("b"),
            tree.root.join("b/b1")
        ]
    );
    assert!(all.len() > 10);
    assert_same_figures(&result, &full);
    assert_ne!(result.totals, before.totals);
    let IndexReuse::Reused {
        base,
        directories,
        largest,
        ..
    } = &result.index_reuse
    else {
        panic!("not reused: {:?}", result.index_reuse);
    };
    assert_eq!(base, &before.scan_id);
    assert_eq!(*directories, EntryCount::new(4));
    assert_eq!(largest.len(), 4);
    assert_eq!(
        result.private_allocation.bytes,
        PrivateBytes::Unavailable {
            cause: PrivateSizeUnavailable::FromIndex
        }
    );
    assert_eq!(
        result.change_basis.as_ref().map(|basis| basis.event_id),
        Some(8)
    );
    assert_eq!(full.index_reuse, IndexReuse::NotRequested);
}

#[test]
fn with_layouts_the_directories_near_a_change_are_measured_and_the_figures_stay_equal() {
    let tree = Tree::new();
    let context: ClassifierContext =
        crate::client::storage::classifier_context(Some(&tree.root), Uid::new(501), None);
    let levels: usize = svalnir_core::storage::Classifier::new(&context).marker_levels();
    assert!((1..=4).contains(&levels));
    let request = request(&tree.root, context);
    let before: ScanResult = base(&request);
    tree.write("b/b1/package.json", 100);
    let (result, opened) = incremental(&request, before, &[tree.path("b/b1")]);
    let (full, _) = scan(&request, ScanBasis::default());
    assert_same_figures(&result, &full);
    assert!(opened.contains(&tree.root.join("a")));
    assert!(!opened.contains(&tree.root.join("deep/l1/l2/l3/l4/l5")));
    assert!(matches!(
        result.index_reuse,
        IndexReuse::Reused { directories, .. } if directories > EntryCount::ZERO
    ));
}

#[test]
fn a_base_that_does_not_match_gives_a_full_scan_with_the_reason() {
    let tree = Tree::new();
    let request = request(&tree.root, home_context(&tree.root));
    let before: ScanResult = base(&request);
    let (_, all) = scan(&request, ScanBasis::default());

    let mut other_volume: ScanResult = before.clone();
    if let Some(identity) = other_volume.volume.identity.as_mut() {
        identity.volume_uuid = Some("00000000-0000-0000-0000-000000000000".to_owned());
    }
    let mut other_root: ScanResult = before.clone();
    other_root.volume.root_object.inode =
        svalnir_core::file::InodeNumber::new(other_root.volume.root_object.inode.get() + 1);
    let mut no_event: ScanResult = before.clone();
    no_event.change_basis = None;
    let mut partial: ScanResult = before.clone();
    partial.coverage = svalnir_core::observation::Coverage::Partial;
    let mut other_limits: ScanResult = before.clone();
    other_limits.limits.max_largest_files = 3;
    let mut other_classifier: ScanResult = before.clone();
    if let Some(basis) = other_classifier.change_basis.as_mut() {
        basis.classifier = Some("other".to_owned());
    }
    let mut no_sums: ScanResult = before.clone();
    for row in &mut no_sums.index {
        row.sums = None;
    }
    for (base, reason) in [
        (other_volume, FullScanReason::OtherVolume),
        (other_root, FullScanReason::OtherVolume),
        (no_event, FullScanReason::NoEventStart),
        (partial, FullScanReason::BaseNotComplete),
        (other_limits, FullScanReason::OtherLimits),
        (other_classifier, FullScanReason::OtherClassifier),
        (no_sums, FullScanReason::NoIndex),
    ] {
        let (result, opened) = incremental(&request, base, &[]);
        assert_eq!(result.index_reuse, IndexReuse::Full { reason });
        assert_eq!(opened, all);
    }
    let (result, opened) = scan(
        &request,
        ScanBasis {
            event_id: Some(9),
            base: BaseChoice::Full(FullScanReason::MustScanSubdirectories),
        },
    );
    assert_eq!(
        result.index_reuse,
        IndexReuse::Full {
            reason: FullScanReason::MustScanSubdirectories
        }
    );
    assert_eq!(opened, all);
}

#[test]
fn a_replaced_directory_with_the_same_name_is_measured() {
    let tree = Tree::new();
    let request = request(&tree.root, home_context(&tree.root));
    let before: ScanResult = base(&request);
    fs::remove_dir_all(tree.root.join("c")).unwrap();
    tree.write("c/c1/c11/smaller.mov", 100);
    let (result, opened) = incremental(&request, before, &[tree.path("")]);
    let (full, _) = scan(&request, ScanBasis::default());
    assert!(opened.contains(&tree.root.join("c/c1/c11")));
    assert_same_figures(&result, &full);
}

#[test]
fn a_two_phase_base_is_reused_and_the_figures_stay_equal() {
    let tree = Tree::new();
    let mut request = request(&tree.root, home_context(&tree.root));
    request.deferred = vec![LosslessPath::from_path(&tree.root.join("c")).unwrap()];
    let before: ScanResult = base(&request);
    assert!(before.index.iter().all(|row| row.sums.is_some()));
    tree.write("c/c1/c11/extra.mov", 6_000);
    let (result, opened) = incremental(&request, before, &[tree.path("c/c1/c11")]);
    let (full, _) = scan(&request, ScanBasis::default());
    assert_same_figures(&result, &full);
    assert!(!opened.contains(&tree.root.join("a")));
    assert!(matches!(result.index_reuse, IndexReuse::Reused { .. }));
}
