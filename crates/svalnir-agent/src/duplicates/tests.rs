//! Fixture tests of the duplicate detection (backlog task `DUP-01`,
//! "Accept"). Each test makes its files in a temporary directory.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use svalnir_core::config::ValidatedConfig;
use svalnir_core::duplicate::{
    DuplicateCompletion, DuplicateLimits, DuplicateResult, DuplicateSource,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{DuplicateResultId, ScanId};
use svalnir_core::plan::ExcludedPaths;
use svalnir_core::quantity::{Bytes, EntryCount};

use super::{
    DetectionObserver, DetectionRequest, DetectionSource, DetectionStage, NoDetectionObserver,
    find_duplicates, store,
};
use crate::protection::ProtectedLocations;
use crate::scan::{
    CancellationToken, NoObserver, ScanLimits, ScanRequest, ScanResult, WallScanClock, run_scan,
};

/// The size of the files of most fixtures: above three samples.
const SIZE: usize = 200 * 1024;

/// A fixture: a root, a home directory, and a state directory, each a
/// temporary directory with its symbolic links resolved.
pub(crate) struct Fixture {
    _directories: [tempfile::TempDir; 3],
    pub(crate) root: PathBuf,
    pub(crate) home: PathBuf,
    pub(crate) state: PathBuf,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let make = || tempfile::tempdir().unwrap();
        let directories: [tempfile::TempDir; 3] = [make(), make(), make()];
        let resolve = |index: usize| std::fs::canonicalize(directories[index].path()).unwrap();
        let (root, home, state) = (resolve(0), resolve(1), resolve(2));
        Self {
            _directories: directories,
            root,
            home,
            state,
        }
    }

    /// Writes `content` to `name` below the root, with its directories.
    pub(crate) fn write(&self, name: &str, content: &[u8]) -> PathBuf {
        let path: PathBuf = self.root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(content).unwrap();
        file.sync_all().unwrap();
        path
    }

    fn gate(&self) -> crate::scan::ConsentGate {
        crate::scan::ConsentGate {
            home: LosslessPath::from_path(&self.home).unwrap(),
            full_disk_access: crate::scan::FullDiskAccess::Unknown,
            left_out: Vec::new(),
        }
    }
    pub(crate) fn locations(&self) -> ProtectedLocations {
        ProtectedLocations::resolve(Some(&self.home), Some(&self.state))
    }
}

/// Content of `size` bytes from `seed`, different in each block of 4 KiB.
pub(crate) fn content(seed: u8, size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| {
            let block: usize = index / 4096;
            u8::try_from((index + block * 7 + usize::from(seed) * 31) % 251).unwrap()
        })
        .collect()
}

pub(crate) fn limits() -> DuplicateLimits {
    DuplicateLimits {
        min_size: Bytes::new(1),
        max_entries: EntryCount::new(1_000_000),
        max_candidates: 10_000,
        max_duration: None,
        max_groups: 100,
        max_members: 100,
    }
}

fn excluded_of(paths: &[&Path]) -> ExcludedPaths {
    let list: Vec<String> = paths
        .iter()
        .map(|path| format!("{:?}", path.to_str().unwrap()))
        .collect();
    let text: String = format!(
        "schema_version = 1\n[protections]\nexcluded_paths = [{}]\n",
        list.join(", ")
    );
    let config: ValidatedConfig = svalnir_core::config::parse_and_validate(&text)
        .result
        .unwrap();
    ExcludedPaths::resolve(config.protections(), None)
}

pub(crate) fn detect_with(
    fixture: &Fixture,
    limits: DuplicateLimits,
    excluded: &ExcludedPaths,
    cancel: &CancellationToken,
    observer: &mut dyn DetectionObserver,
) -> DuplicateResult {
    let root: LosslessPath = LosslessPath::from_path(&fixture.root).unwrap();
    let locations: ProtectedLocations = fixture.locations();
    let id: DuplicateResultId = DuplicateResultId::new("dup-test").unwrap();
    find_duplicates(
        &DetectionRequest {
            result_id: &id,
            source: DetectionSource::Root { root: &root },
            consent: &fixture.gate(),
            limits,
            locations: &locations,
            excluded,
        },
        cancel,
        &WallScanClock,
        observer,
    )
    .unwrap()
}

pub(crate) fn detect(fixture: &Fixture) -> DuplicateResult {
    detect_with(
        fixture,
        limits(),
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut NoDetectionObserver,
    )
}

fn member_paths(result: &DuplicateResult, group: usize) -> Vec<PathBuf> {
    result.groups[group]
        .members
        .iter()
        .map(|member| member.path.to_path_buf())
        .collect()
}

#[test]
fn equal_files_are_one_group_with_the_private_figure_of_one_copy() {
    let fixture = Fixture::new();
    let first: PathBuf = fixture.write("a/one.bin", &content(1, SIZE));
    let second: PathBuf = fixture.write("b/two.bin", &content(1, SIZE));
    fixture.write("c/other.bin", &content(2, SIZE));
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.completion, DuplicateCompletion::Complete);
    assert_eq!(result.source, DuplicateSource::Root);
    assert_eq!(result.groups.len(), 1);
    assert_eq!(member_paths(&result, 0), vec![first, second]);
    let group = &result.groups[0];
    assert_eq!(group.logical_bytes, Bytes::new(SIZE as u64));
    assert!(!group.clones);
    assert_eq!(result.counts.candidates, 3);
    assert_eq!(result.counts.read_in_full, 2);
    // Each copy has private blocks only: the removal of one returns the
    // private bytes of one copy, which the volume reports or not.
    if let Some(reclaim) = group.reclaim.value() {
        let private = group.members[0].private_bytes.value().unwrap();
        assert_eq!(reclaim, private);
        assert!(reclaim.get() > 0);
        assert_eq!(result.reclaim_total, reclaim);
    } else {
        assert_eq!(result.reclaim_unavailable, 1);
    }
}

#[test]
fn equal_size_with_different_content_is_no_group() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(1, SIZE));
    fixture.write("two.bin", &content(2, SIZE));
    // The same samples (start, middle, end) and a different byte between
    // them: the content stage separates the two.
    let mut third: Vec<u8> = content(3, SIZE);
    fixture.write("three.bin", &third);
    third[40 * 1024] ^= 0xff;
    fixture.write("four.bin", &third);
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.sampled, 4);
    assert_eq!(result.counts.read_in_full, 2);
    assert_eq!(result.completion, DuplicateCompletion::Complete);
}

#[test]
fn small_files_are_read_in_full_at_the_sample_stage() {
    let fixture = Fixture::new();
    fixture.write("one.txt", &content(4, 1000));
    fixture.write("two.txt", &content(4, 1000));
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups.len(), 1);
    assert_eq!(result.counts.read_in_full, 2);
    assert_eq!(result.counts.bytes_read, Bytes::new(2000));
}

#[test]
fn hard_links_are_not_candidates() {
    let fixture = Fixture::new();
    let first: PathBuf = fixture.write("one.bin", &content(5, SIZE));
    std::fs::hard_link(&first, fixture.root.join("link.bin")).unwrap();
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.hard_linked, 2);
    assert_eq!(result.counts.candidates, 0);
}

#[test]
fn a_symbolic_link_is_not_followed_and_is_not_a_member() {
    let fixture = Fixture::new();
    let first: PathBuf = fixture.write("one.bin", &content(6, SIZE));
    std::os::unix::fs::symlink(&first, fixture.root.join("link.bin")).unwrap();
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.candidates, 1);
}

#[test]
fn files_below_the_minimum_size_are_not_candidates() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(7, 100));
    fixture.write("two.bin", &content(7, 100));
    let mut bounds: DuplicateLimits = limits();
    bounds.min_size = Bytes::new(101);
    let result: DuplicateResult = detect_with(
        &fixture,
        bounds,
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut NoDetectionObserver,
    );
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.below_minimum_size, 2);
}

#[test]
fn files_in_a_repository_are_not_candidates() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.root.join("project/.git")).unwrap();
    fixture.write("project/src/one.bin", &content(8, SIZE));
    fixture.write("project/.git/objects/two.bin", &content(8, SIZE));
    fixture.write("outside.bin", &content(8, SIZE));
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.in_repository, 2);
    assert_eq!(result.counts.candidates, 1);
}

#[test]
fn a_file_of_the_state_directory_is_protected() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(9, SIZE));
    let state_file: PathBuf = fixture.state.join("copy.bin");
    std::fs::write(&state_file, content(9, SIZE)).unwrap();
    // The state directory is the root of this detection.
    let root: LosslessPath = LosslessPath::from_path(&fixture.state).unwrap();
    let locations: ProtectedLocations = fixture.locations();
    let id: DuplicateResultId = DuplicateResultId::new("dup-state").unwrap();
    let result: DuplicateResult = find_duplicates(
        &DetectionRequest {
            result_id: &id,
            source: DetectionSource::Root { root: &root },
            consent: &fixture.gate(),
            limits: limits(),
            locations: &locations,
            excluded: &ExcludedPaths::default(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoDetectionObserver,
    )
    .unwrap();
    assert_eq!(result.counts.protected, 1);
    assert_eq!(result.counts.candidates, 0);
}

#[test]
fn a_member_in_an_excluded_path_is_reported_and_marked() {
    let fixture = Fixture::new();
    fixture.write("kept/one.bin", &content(10, SIZE));
    fixture.write("other/two.bin", &content(10, SIZE));
    let excluded: ExcludedPaths = excluded_of(&[&fixture.root.join("kept")]);
    let result: DuplicateResult = detect_with(
        &fixture,
        limits(),
        &excluded,
        &CancellationToken::new(),
        &mut NoDetectionObserver,
    );
    assert_eq!(result.groups.len(), 1);
    let flags: Vec<bool> = result.groups[0]
        .members
        .iter()
        .map(|member| member.excluded_path)
        .collect();
    assert_eq!(flags, vec![true, false]);
}

/// Rewrites one file with the same size when a stage starts.
struct ChangeAt {
    stage: DetectionStage,
    path: PathBuf,
    done: bool,
}

impl DetectionObserver for ChangeAt {
    fn stage(&mut self, stage: DetectionStage, _files: Option<u64>) {
        if stage == self.stage && !self.done {
            self.done = true;
            let mut changed: Vec<u8> = std::fs::read(&self.path).unwrap();
            changed[0] ^= 0xff;
            std::fs::write(&self.path, changed).unwrap();
        }
    }
}

#[test]
fn a_file_that_changes_during_the_content_stage_drops_its_group() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(11, SIZE));
    let second: PathBuf = fixture.write("two.bin", &content(11, SIZE));
    fixture.write("three.bin", &content(12, SIZE));
    fixture.write("four.bin", &content(12, SIZE));
    let mut observer = ChangeAt {
        stage: DetectionStage::Content,
        path: second,
        done: false,
    };
    let result: DuplicateResult = detect_with(
        &fixture,
        limits(),
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut observer,
    );
    assert!(observer.done);
    assert_eq!(result.groups_dropped, 1);
    assert_eq!(result.groups.len(), 1);
    assert_eq!(result.groups[0].members.len(), 2);
    assert!(
        result.groups[0]
            .members
            .iter()
            .all(|member| !member.path.to_path_buf().ends_with("two.bin"))
    );
}

#[test]
fn a_file_that_changes_before_the_confirmation_drops_its_group() {
    let fixture = Fixture::new();
    fixture.write("one.txt", &content(13, 1000));
    let second: PathBuf = fixture.write("two.txt", &content(13, 1000));
    let mut observer = ChangeAt {
        stage: DetectionStage::Confirmation,
        path: second,
        done: false,
    };
    let result: DuplicateResult = detect_with(
        &fixture,
        limits(),
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut observer,
    );
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.groups_dropped, 1);
}

/// Cancels the detection when a stage starts.
struct CancelAt<'a> {
    stage: DetectionStage,
    cancel: &'a CancellationToken,
}

impl DetectionObserver for CancelAt<'_> {
    fn stage(&mut self, stage: DetectionStage, _files: Option<u64>) {
        if stage == self.stage {
            self.cancel.cancel();
        }
    }
}

#[test]
fn a_cancelled_detection_has_no_unconfirmed_group() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(14, SIZE));
    fixture.write("two.bin", &content(14, SIZE));
    for stage in [
        DetectionStage::Candidates,
        DetectionStage::Samples,
        DetectionStage::Content,
        DetectionStage::Confirmation,
    ] {
        let cancel = CancellationToken::new();
        let result: DuplicateResult = detect_with(
            &fixture,
            limits(),
            &ExcludedPaths::default(),
            &cancel,
            &mut CancelAt {
                stage,
                cancel: &cancel,
            },
        );
        assert_eq!(
            result.completion,
            DuplicateCompletion::Cancelled,
            "{stage:?}"
        );
        assert_eq!(result.groups, Vec::new(), "{stage:?}");
    }
}

#[test]
fn the_bound_of_the_candidates_stops_the_walk() {
    let fixture = Fixture::new();
    for index in 0..4 {
        fixture.write(&format!("{index}.bin"), &content(15, 1000));
    }
    let mut bounds: DuplicateLimits = limits();
    bounds.max_candidates = 2;
    let result: DuplicateResult = detect_with(
        &fixture,
        bounds,
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut NoDetectionObserver,
    );
    assert_eq!(result.completion, DuplicateCompletion::LimitReached);
    assert_eq!(result.counts.candidates, 2);
}

#[test]
fn the_bounds_of_the_members_and_of_the_groups_count_the_rest() {
    let fixture = Fixture::new();
    for index in 0..3 {
        fixture.write(&format!("a{index}.bin"), &content(16, 1000));
        fixture.write(&format!("b{index}.bin"), &content(17, 1000));
    }
    let mut bounds: DuplicateLimits = limits();
    bounds.max_members = 2;
    bounds.max_groups = 1;
    let result: DuplicateResult = detect_with(
        &fixture,
        bounds,
        &ExcludedPaths::default(),
        &CancellationToken::new(),
        &mut NoDetectionObserver,
    );
    assert_eq!(result.groups.len(), 1);
    assert_eq!(result.groups_omitted, 1);
    assert_eq!(result.groups[0].members.len(), 2);
    assert_eq!(result.groups[0].members_omitted, 1);
}

#[test]
fn the_large_files_of_a_saved_scan_are_a_source() {
    let fixture = Fixture::new();
    fixture.write("Downloads/one.bin", &content(18, SIZE));
    fixture.write("Downloads/two.bin", &content(18, SIZE));
    let scan: ScanResult = run_scan(
        &ScanRequest {
            scan_id: ScanId::new("scan-dup").unwrap(),
            root: LosslessPath::from_path(&fixture.root).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap();
    let locations: ProtectedLocations = fixture.locations();
    let id: DuplicateResultId = DuplicateResultId::new("dup-scan").unwrap();
    let mut gate = fixture.gate();
    gate.home = scan.root.clone();
    gate.full_disk_access = crate::scan::FullDiskAccess::Granted;
    gate.left_out
        .push(svalnir_core::config::GuardedFolder::Downloads);
    let result: DuplicateResult = find_duplicates(
        &DetectionRequest {
            result_id: &id,
            source: DetectionSource::Scan(&scan),
            consent: &gate,
            limits: limits(),
            locations: &locations,
            excluded: &ExcludedPaths::default(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoDetectionObserver,
    )
    .unwrap();
    assert_eq!(result.completion, DuplicateCompletion::Partial);
    assert_eq!(result.counts.bytes_read, Bytes::ZERO);
    assert_eq!(result.counts.files_examined, 0);
    assert_eq!(result.regions.len(), 2);
    let result: DuplicateResult = find_duplicates(
        &DetectionRequest {
            result_id: &id,
            source: DetectionSource::Scan(&scan),
            consent: &fixture.gate(),
            limits: limits(),
            locations: &locations,
            excluded: &ExcludedPaths::default(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoDetectionObserver,
    )
    .unwrap();
    assert_eq!(
        result.source,
        DuplicateSource::Scan {
            scan_id: scan.scan_id.clone()
        }
    );
    assert_eq!(result.groups.len(), 1);

    let folder = LosslessPath::from_path(&scan.root.to_path_buf().join("Downloads")).unwrap();
    let mut inside = scan.clone();
    inside.root = folder;
    inside.volume.root_object = crate::duplicates::read::object_of(
        &std::fs::symlink_metadata(inside.root.to_path_buf()).unwrap(),
    )
    .unwrap();
    let result = find_duplicates(
        &DetectionRequest {
            result_id: &id,
            source: DetectionSource::Scan(&inside),
            consent: &gate,
            limits: limits(),
            locations: &locations,
            excluded: &ExcludedPaths::default(),
        },
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoDetectionObserver,
    )
    .unwrap();
    assert!(
        result
            .regions
            .iter()
            .all(|region| region.cause != "consent_required")
    );
}

#[test]
fn a_saved_result_is_read_again_and_another_version_is_refused() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(19, 1000));
    fixture.write("two.bin", &content(19, 1000));
    let result: DuplicateResult = detect(&fixture);
    let state: PathBuf = fixture.state.join("state");
    let saved: PathBuf = store::save(&state, &result).unwrap();
    let read: DuplicateResult = store::load(&state, &result.result_id).unwrap();
    assert_eq!(read.groups.len(), 1);
    assert_eq!(read.groups[0].digest, result.groups[0].digest);
    let text: String = std::fs::read_to_string(&saved).unwrap().replacen(
        "\"schema_version\":1",
        "\"schema_version\":2",
        1,
    );
    std::fs::write(&saved, text).unwrap();
    assert!(matches!(
        store::load(&state, &result.result_id),
        Err(store::StoreError::NotUsable)
    ));
    let unknown: DuplicateResultId = DuplicateResultId::new("dup-unknown").unwrap();
    assert!(matches!(
        store::load(&state, &unknown),
        Err(store::StoreError::NotFound)
    ));
}

/// Makes `clone` an APFS clone of `source`.
#[cfg(target_os = "macos")]
pub(crate) fn clone_file(source: &Path, clone: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let source = CString::new(source.as_os_str().as_bytes()).unwrap();
    let target = CString::new(clone.as_os_str().as_bytes()).unwrap();
    // SAFETY: the two pointers are of NUL-terminated strings that live for
    // the call, and the flags are zero.
    unsafe { libc::clonefile(source.as_ptr(), target.as_ptr(), 0) == 0 }
}

#[cfg(target_os = "macos")]
#[test]
fn a_group_of_clones_has_no_reclaim() {
    let fixture = Fixture::new();
    let first: PathBuf = fixture.write("one.bin", &content(20, SIZE));
    if !clone_file(&first, &fixture.root.join("clone.bin")) {
        // The temporary directory is not on APFS: no clone can be made.
        return;
    }
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups.len(), 1);
    let group = &result.groups[0];
    assert!(group.members.iter().all(|member| member.clone_family));
    assert!(group.clones);
    assert_eq!(group.reclaim.value(), Some(Bytes::ZERO));
}

#[test]
fn a_file_in_a_trash_is_not_a_candidate() {
    let fixture = Fixture::new();
    fixture.write("one.bin", &content(21, SIZE));
    fixture.write(".Trash/one.bin", &content(21, SIZE));
    fixture.write("Volume/.Trashes/501/one.bin", &content(21, SIZE));
    let result: DuplicateResult = detect(&fixture);
    assert_eq!(result.groups, Vec::new());
    assert_eq!(result.counts.protected, 2);
    assert_eq!(result.counts.candidates, 1);
}
