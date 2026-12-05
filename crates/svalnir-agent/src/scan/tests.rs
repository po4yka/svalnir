//! Tests of the scanner. Each test works in its own temporary directory.
//! No test reads a directory of the user.

use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use svalnir_core::file::{DeviceNumber, LosslessPath};
use svalnir_core::id::{
    AdapterId, BootId, ClockDomainId, CollectorEpochId, MountId, SampleId, ScanId, VolumeId,
    WorkerId,
};
use svalnir_core::observation::{
    Coverage, MetricKind, Reading, Sample, ScopeKind, Source, UnavailableReason, Unit,
};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::time::{MonotonicNanos, WallTime};
use svalnir_core::volume::{CapacityDomainMembership, VolumeIdentity};

use super::native::{PrivateAttributes, RawMetadata};
use super::private::{CloneShare, FilePart, file_part};
use super::top::TopList;
use super::walk::{Injection, MetadataHook, PrivateHook, budget_from_limit, join_name, scan_with};
use super::{
    CancellationToken, DirectoryRecord, EntryKind, EntryRecord, LargeFile, NoObserver,
    PrivateAllocation, PrivateBytes, PrivateSizeUnavailable, RegionCause, RegionKind, ScanClock,
    ScanCompletion, ScanError, ScanLimits, ScanObserver, ScanRequest, ScanResult, ScanTimestamp,
    WallScanClock, run_scan,
};
use super::{DirectoryListing, MAX_SCAN_WORKERS, run_scan_with_listing};

static NEXT_TREE: AtomicU32 = AtomicU32::new(0);

/// A temporary directory that the test owns. `Drop` removes it.
struct TempTree {
    root: PathBuf,
}

impl TempTree {
    fn new(tag: &str) -> Self {
        let base: PathBuf = std::env::temp_dir().canonicalize().unwrap();
        let root: PathBuf = base.join(format!(
            "svalnir-scan-test-{}-{}-{tag}",
            std::process::id(),
            NEXT_TREE.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root).unwrap();
        Self { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path: PathBuf = self.path(relative);
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// Makes a file of `length` bytes and writes it to the disk, so that
    /// its block count does not change after the test reads it.
    fn file(&self, relative: &str, length: usize) -> PathBuf {
        let path: PathBuf = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![0x5a_u8; length]).unwrap();
        fs::File::open(&path).unwrap().sync_all().unwrap();
        path
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        restore_access(&self.root);
        drop(fs::remove_dir_all(&self.root));
    }
}

/// Gives the owner access to each directory again, so that `Drop` can
/// remove a tree that a failed test left with a mode 000 directory.
fn restore_access(directory: &Path) {
    drop(fs::set_permissions(
        directory,
        fs::Permissions::from_mode(0o700),
    ));
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            restore_access(&entry.path());
        }
    }
}

/// The totals of a tree from `std::fs`, as a second measurement.
#[derive(Debug, Default, PartialEq, Eq)]
struct Expected {
    logical: u64,
    allocated: u64,
    entries: u64,
}

fn expected(root: &Path) -> Expected {
    let mut total = Expected {
        allocated: fs::metadata(root).unwrap().blocks() * 512,
        ..Expected::default()
    };
    add_expected(root, &mut HashSet::new(), &mut total);
    total
}

fn add_expected(directory: &Path, seen: &mut HashSet<u64>, total: &mut Expected) {
    for entry in fs::read_dir(directory).unwrap() {
        let path: PathBuf = entry.unwrap().path();
        let metadata: fs::Metadata = fs::symlink_metadata(&path).unwrap();
        total.entries += 1;
        if metadata.is_dir() {
            total.allocated += metadata.blocks() * 512;
            add_expected(&path, seen, total);
        } else if metadata.is_file() || metadata.is_symlink() {
            if metadata.nlink() > 1 && !seen.insert(metadata.ino()) {
                continue;
            }
            total.logical += metadata.len();
            total.allocated += metadata.blocks() * 512;
        }
    }
}

fn request(root: &Path, limits: ScanLimits) -> ScanRequest {
    ScanRequest {
        scan_id: ScanId::new("scan_test").unwrap(),
        root: LosslessPath::from_path(root).unwrap(),
        limits,
        volume: None,
        categories: None,
        consent: None,
        deferred: Vec::new(),
    }
}

fn scan(root: &Path) -> ScanResult {
    scan_limited(root, ScanLimits::default())
}

fn scan_limited(root: &Path, limits: ScanLimits) -> ScanResult {
    run_scan(
        &request(root, limits),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap()
}

fn scan_observed(root: &Path, observer: &mut dyn ScanObserver) -> ScanResult {
    run_scan(
        &request(root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        observer,
    )
    .unwrap()
}

fn scan_listed(
    root: &Path,
    listing: DirectoryListing,
    observer: &mut dyn ScanObserver,
) -> ScanResult {
    run_scan_with_listing(
        &request(root, ScanLimits::default()),
        listing,
        &CancellationToken::new(),
        &WallScanClock,
        observer,
    )
    .unwrap()
}

/// Scans with changed metadata for each entry whose file name is `name`.
fn scan_injected(
    root: &Path,
    name: &'static str,
    change: impl Fn(&mut RawMetadata) + 'static,
) -> ScanResult {
    let hook: MetadataHook = Box::new(move |path: &Path, metadata: &mut RawMetadata| {
        if path.file_name() == Some(OsStr::new(name)) {
            change(metadata);
        }
    });
    scan_with(
        &request(root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            metadata: Some(hook),
            ..Injection::default()
        },
    )
    .unwrap()
}

fn lossless(path: &Path) -> LosslessPath {
    LosslessPath::from_path(path).unwrap()
}

fn count(value: u64) -> EntryCount {
    EntryCount::new(value)
}

fn assert_complete(result: &ScanResult) {
    assert_eq!(result.completion, ScanCompletion::Finished);
    assert_eq!(result.coverage, Coverage::Complete);
    assert_eq!(result.regions, []);
    assert_eq!(result.regions_omitted, count(0));
}

/// Each name is in one kind count.
fn assert_kind_counts_agree(result: &ScanResult) {
    let totals = result.totals;
    assert_eq!(
        totals.entries.get(),
        totals.files.get()
            + totals.directories.get()
            + totals.symlinks.get()
            + totals.other_entries.get()
    );
}

#[test]
fn a_nested_tree_has_known_totals() {
    let tree = TempTree::new("nested");
    tree.file("a.bin", 1_000);
    tree.file("sub/b.bin", 5_000);
    let largest: PathBuf = tree.file("sub/deep/c.bin", 70_000);
    tree.dir("empty");

    let result: ScanResult = scan(&tree.root);
    let oracle: Expected = expected(&tree.root);

    assert_complete(&result);
    assert_eq!(result.totals.logical_bytes, Bytes::new(76_000));
    assert_eq!(oracle.logical, 76_000);
    assert_eq!(result.totals.allocated_bytes, Bytes::new(oracle.allocated));
    assert_eq!(result.totals.entries, count(6));
    assert_eq!(result.entries_examined, count(6));
    assert_eq!(result.totals.files, count(3));
    assert_eq!(result.totals.directories, count(3));
    assert_eq!(result.totals.symlinks, count(0));
    assert_kind_counts_agree(&result);
    assert!(!result.shared_storage.hard_linked_data_found());
    assert_eq!(result.boundaries, []);

    let first: &LargeFile = &result.largest_files[0];
    assert_eq!(first.path, lossless(&largest));
    assert_eq!(first.logical_bytes, Bytes::new(70_000));
    assert_eq!(first.link_count, count(1));
    assert_eq!(
        first.object.inode.get(),
        fs::metadata(&largest).unwrap().ino()
    );
    assert_eq!(result.largest_files.len(), 3);

    let sub = &result.largest_directories[0];
    assert_eq!(sub.path, lossless(&tree.path("sub")));
    assert_eq!(sub.logical_bytes, Bytes::new(75_000));
    assert_eq!(sub.entries, count(3));
    assert_eq!(sub.coverage, Coverage::Complete);
    assert_eq!(
        sub.allocated_bytes,
        Bytes::new(expected(&tree.path("sub")).allocated)
    );
    // The root is not in the list of the largest directories.
    assert_eq!(result.largest_directories.len(), 3);

    let root_metadata: fs::Metadata = fs::metadata(&tree.root).unwrap();
    assert_eq!(
        i64::from(result.volume.device.get()),
        i64::try_from(root_metadata.dev()).unwrap()
    );
    assert_eq!(result.volume.root_object.inode.get(), root_metadata.ino());
    assert_eq!(result.root, lossless(&tree.root));
    assert!(result.started.wall.is_some());
    assert!(result.finished.wall >= result.started.wall);
    assert!(result.elapsed.is_some());
}

#[cfg(target_os = "macos")]
#[test]
fn the_volume_evidence_has_the_filesystem_type_and_the_mount_point() {
    let tree = TempTree::new("volume");
    let result: ScanResult = scan(&tree.root);
    let filesystem_type: String = result.volume.filesystem_type.unwrap();
    assert_ne!(filesystem_type, "");
    // The path of the root can be a firmlink path that does not start with
    // the mount point, so the test compares the devices.
    let mount_point: PathBuf = result.volume.mount_point.unwrap().to_path_buf();
    assert!(mount_point.is_absolute());
    assert_eq!(
        fs::metadata(&mount_point).unwrap().dev(),
        fs::metadata(&tree.root).unwrap().dev()
    );
}

#[test]
fn an_empty_root_has_measured_zero_totals() {
    let tree = TempTree::new("empty");
    let result: ScanResult = scan(&tree.root);
    assert_complete(&result);
    assert_eq!(result.totals.logical_bytes, Bytes::ZERO);
    assert_eq!(result.totals.entries, count(0));
    assert_eq!(result.largest_files, []);
    assert_eq!(result.largest_directories, []);
}

#[derive(Default)]
struct Recorder {
    entries: Vec<(PathBuf, EntryKind, u32, bool, u64)>,
    opened: Vec<PathBuf>,
    finished: Vec<(PathBuf, u64, Coverage)>,
}

impl ScanObserver for Recorder {
    fn directory_opened(&mut self, path: &Path) {
        self.opened.push(path.to_path_buf());
    }

    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        assert_eq!(entry.lossless_path().unwrap(), lossless(entry.path));
        self.entries.push((
            entry.path.to_path_buf(),
            entry.kind,
            entry.depth,
            entry.counted_in_totals,
            entry.link_count,
        ));
    }

    fn directory_finished(&mut self, directory: &DirectoryRecord<'_>) {
        self.finished.push((
            directory.path.to_path_buf(),
            directory.entries.get(),
            directory.coverage.clone(),
        ));
    }
}

/// An observer that keeps the owner and the times of each entry.
#[derive(Default)]
struct Owners {
    entries: Vec<(PathBuf, Uid, Option<WallTime>, Option<WallTime>)>,
}

impl ScanObserver for Owners {
    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        self.entries.push((
            entry.path.to_path_buf(),
            entry.owner,
            entry.modified,
            entry.changed,
        ));
    }
}

#[test]
fn an_entry_record_has_the_owner_and_the_times_of_its_object() {
    let tree = TempTree::new("owner");
    tree.file("f.bin", 10);
    tree.dir("sub");
    symlink("f.bin", tree.path("link")).unwrap();

    let mut owners = Owners::default();
    let result: ScanResult = scan_observed(&tree.root, &mut owners);
    assert_complete(&result);
    assert_eq!(owners.entries.len(), 3);
    for (path, owner, modified, changed) in owners.entries {
        // The values are those of the object itself: a symbolic link is
        // not followed.
        let metadata = fs::symlink_metadata(&path).unwrap();
        let time = |seconds: i64, nanoseconds: i64| {
            WallTime::from_unix(seconds, u32::try_from(nanoseconds).unwrap()).unwrap()
        };
        assert_eq!(owner, Uid::new(metadata.uid()), "{}", path.display());
        assert_eq!(
            modified,
            Some(time(metadata.mtime(), metadata.mtime_nsec())),
            "{}",
            path.display()
        );
        assert_eq!(
            changed,
            Some(time(metadata.ctime(), metadata.ctime_nsec())),
            "{}",
            path.display()
        );
    }
}

#[test]
fn a_hard_linked_file_is_counted_one_time() {
    let tree = TempTree::new("hardlink");
    let first: PathBuf = tree.file("f.bin", 8_192);
    fs::hard_link(&first, tree.path("g.bin")).unwrap();
    tree.dir("sub");
    fs::hard_link(&first, tree.path("sub/h.bin")).unwrap();

    let mut recorder = Recorder::default();
    let result: ScanResult = scan_observed(&tree.root, &mut recorder);
    let oracle: Expected = expected(&tree.root);

    assert_complete(&result);
    assert_eq!(result.totals.logical_bytes, Bytes::new(8_192));
    assert_eq!(result.totals.allocated_bytes, Bytes::new(oracle.allocated));
    // Each name is an entry. The sizes have the object one time.
    assert_eq!(result.totals.entries, count(4));
    assert_eq!(result.totals.files, count(3));
    assert_kind_counts_agree(&result);
    assert!(result.shared_storage.hard_linked_data_found());
    assert_eq!(result.shared_storage.hard_linked_objects, count(1));
    assert_eq!(
        result.shared_storage.hard_link_names_not_counted_again,
        count(2)
    );
    assert_eq!(result.largest_files.len(), 1);
    assert_eq!(result.largest_files[0].link_count, count(3));
    assert_eq!(result.largest_files[0].logical_bytes, Bytes::new(8_192));

    let files: Vec<_> = recorder
        .entries
        .iter()
        .filter(|entry| entry.1 == EntryKind::File)
        .collect();
    assert_eq!(files.len(), 3);
    assert_eq!(files.iter().filter(|entry| entry.3).count(), 1);
    assert!(files.iter().all(|entry| entry.4 == 3));
}

#[test]
fn a_symlink_is_recorded_and_not_followed() {
    let outside = TempTree::new("symlink-outside");
    outside.file("big.bin", 100_000);
    let tree = TempTree::new("symlink");
    tree.file("real.bin", 10);
    symlink(&outside.root, tree.path("to-outside-dir")).unwrap();
    symlink(outside.path("big.bin"), tree.path("to-outside-file")).unwrap();
    symlink(tree.path("loop-b"), tree.path("loop-a")).unwrap();
    symlink(tree.path("loop-a"), tree.path("loop-b")).unwrap();
    symlink(".", tree.path("to-self")).unwrap();
    symlink("missing-target", tree.path("dangling")).unwrap();

    let mut recorder = Recorder::default();
    let result: ScanResult = scan_observed(&tree.root, &mut recorder);
    let oracle: Expected = expected(&tree.root);

    assert_complete(&result);
    assert_eq!(result.totals.symlinks, count(6));
    assert_eq!(result.totals.files, count(1));
    assert_eq!(result.totals.directories, count(0));
    assert_eq!(result.totals.entries, count(7));
    // The logical size has the 10 bytes of the file and the length of each
    // link text. It has nothing of the 100 000 bytes outside the root.
    assert_eq!(result.totals.logical_bytes, Bytes::new(oracle.logical));
    assert!(result.totals.logical_bytes < Bytes::new(100_000));
    assert_eq!(result.totals.allocated_bytes, Bytes::new(oracle.allocated));
    // Only the root was opened.
    assert_eq!(recorder.opened, std::slice::from_ref(&tree.root));
    assert_eq!(result.largest_files.len(), 1);
}

#[test]
fn a_root_that_is_a_symlink_is_resolved() {
    let tree = TempTree::new("root-link-target");
    tree.file("x.bin", 300);
    let holder = TempTree::new("root-link");
    let link: PathBuf = holder.path("link");
    symlink(&tree.root, &link).unwrap();

    let result: ScanResult = scan(&link);
    assert_complete(&result);
    assert_eq!(result.totals.logical_bytes, Bytes::new(300));
    assert_eq!(result.root, lossless(&link));
    assert_eq!(result.largest_files[0].path, lossless(&link.join("x.bin")));
    assert_eq!(
        result.volume.root_object.inode.get(),
        fs::metadata(&tree.root).unwrap().ino()
    );
}

#[test]
fn an_unreadable_directory_is_an_inaccessible_region() {
    let tree = TempTree::new("unreadable");
    tree.file("ok/x.bin", 100);
    tree.file("locked/y.bin", 200);
    let locked: PathBuf = tree.path("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&locked).is_ok() {
        // The test runs as a user that the mode does not restrict.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }

    let result: ScanResult = scan(&tree.root);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(result.completion, ScanCompletion::Finished);
    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    let region = &result.regions[0];
    assert_eq!(region.path, lossless(&locked));
    assert_eq!(region.cause, RegionCause::PermissionDenied);
    assert_eq!(region.kind(), RegionKind::Inaccessible);
    assert_eq!(region.native_errno, Some(libc::EACCES));
    // The measured part stays. The directory is a counted name, and the
    // file in it is not a zero-size entry: it is not an entry.
    assert_eq!(result.totals.logical_bytes, Bytes::new(100));
    assert_eq!(result.totals.entries, count(3));
    assert_eq!(result.totals.directories, count(2));
    assert_eq!(result.totals.files, count(1));
    assert_eq!(result.largest_directories.len(), 1);
    assert_eq!(result.largest_directories[0].coverage, Coverage::Complete);
}

/// Runs an action when the scan lists or measures a name.
struct OnName<F: FnMut(&Path)> {
    name: &'static str,
    at_measure: bool,
    action: F,
}

impl<F: FnMut(&Path)> ScanObserver for OnName<F> {
    fn entry_listed(&mut self, path: &Path) {
        if !self.at_measure && path.file_name() == Some(OsStr::new(self.name)) {
            (self.action)(path);
        }
    }

    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        if self.at_measure && entry.path.file_name() == Some(OsStr::new(self.name)) {
            (self.action)(entry.path);
        }
    }
}

#[test]
fn an_entry_removed_during_the_scan_is_a_changed_region() {
    let tree = TempTree::new("removed");
    tree.file("keep.bin", 400);
    let victim: PathBuf = tree.file("victim.bin", 900);
    let mut observer = OnName {
        name: "victim.bin",
        at_measure: false,
        action: |path: &Path| fs::remove_file(path).unwrap(),
    };

    // With `readdir`, the scan measures the name after the listing, so the
    // removal is a region.
    let result: ScanResult = scan_listed(&tree.root, DirectoryListing::Readdir, &mut observer);

    assert_eq!(result.completion, ScanCompletion::Finished);
    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&victim));
    assert_eq!(result.regions[0].cause, RegionCause::Disappeared);
    assert_eq!(result.regions[0].kind(), RegionKind::Changed);
    assert_eq!(result.regions[0].native_errno, Some(libc::ENOENT));
    assert_eq!(result.totals.logical_bytes, Bytes::new(400));
    assert_eq!(result.totals.entries, count(1));
    assert_eq!(result.entries_examined, count(2));
}

#[cfg(target_os = "macos")]
#[test]
fn a_bulk_listing_measures_a_name_at_the_listing() {
    let tree = TempTree::new("removed-bulk");
    tree.file("keep.bin", 400);
    let victim: PathBuf = tree.file("victim.bin", 900);
    let mut observer = OnName {
        name: "victim.bin",
        at_measure: false,
        action: |path: &Path| fs::remove_file(path).unwrap(),
    };

    // The batch has the metadata of each name, so the file removed after
    // the listing is in the totals, as it was at the listing.
    let result: ScanResult = scan_listed(&tree.root, DirectoryListing::Bulk, &mut observer);

    assert_eq!(result.completion, ScanCompletion::Finished);
    assert!(!victim.exists());
    assert_eq!(result.regions, []);
    assert_eq!(result.totals.logical_bytes, Bytes::new(1_300));
    assert_eq!(result.totals.entries, count(2));
}

#[test]
fn a_directory_replaced_by_a_symlink_does_not_redirect_the_scan() {
    let outside = TempTree::new("replaced-outside");
    outside.file("secret.bin", 50_000);
    let tree = TempTree::new("replaced");
    tree.file("target/inner.bin", 700);
    tree.file("keep.bin", 30);
    let moved: PathBuf = outside.path("moved");
    let outside_root: PathBuf = outside.root.clone();
    // After the scan measures `target` and before it opens it, another
    // actor moves the directory away and puts a symbolic link at the name.
    let mut observer = OnName {
        name: "target",
        at_measure: true,
        action: move |path: &Path| {
            fs::rename(path, &moved).unwrap();
            symlink(&outside_root, path).unwrap();
        },
    };

    let result: ScanResult = scan_observed(&tree.root, &mut observer);

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&tree.path("target")));
    assert_eq!(result.regions[0].cause, RegionCause::IdentityChanged);
    assert_eq!(result.regions[0].kind(), RegionKind::Changed);
    // The no-follow open of a symbolic link fails with `ENOTDIR` on macOS
    // and with `ELOOP` on Linux.
    assert!(matches!(
        result.regions[0].native_errno,
        Some(libc::ELOOP | libc::ENOTDIR)
    ));
    // Nothing outside the root is in the totals.
    assert_eq!(result.totals.logical_bytes, Bytes::new(30));
    assert_eq!(result.totals.files, count(1));
    assert_eq!(result.largest_files.len(), 1);
}

#[test]
fn a_directory_replaced_by_another_directory_is_a_changed_region() {
    let tree = TempTree::new("swapped");
    tree.file("swapped/inner.bin", 700);
    tree.file("keep.bin", 30);
    let result: ScanResult = scan_injected(&tree.root, "swapped", |metadata| {
        // The measurement saw another object than the one that the open
        // call finds.
        metadata.inode += 1;
    });

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::IdentityChanged);
    assert_eq!(result.regions[0].native_errno, None);
    assert_eq!(result.totals.logical_bytes, Bytes::new(30));
}

#[test]
fn a_mount_boundary_is_recorded_and_not_crossed() {
    let tree = TempTree::new("boundary");
    tree.file("other/inner.bin", 100);
    tree.file("keep/x.bin", 50);
    let root_device: i32 = i32::try_from(fs::metadata(&tree.root).unwrap().dev()).unwrap();
    let other_device = DeviceNumber::new(root_device.wrapping_add(1));
    let result: ScanResult = scan_injected(&tree.root, "other", move |metadata| {
        metadata.device = Some(other_device);
    });

    // A boundary is outside the scope, so the coverage stays complete.
    assert_complete(&result);
    assert_eq!(result.boundaries.len(), 1);
    assert_eq!(result.boundaries[0].path, lossless(&tree.path("other")));
    assert_eq!(result.boundaries[0].device, Some(other_device));
    assert_eq!(result.boundaries_omitted, count(0));
    assert_eq!(result.totals.logical_bytes, Bytes::new(50));
    assert_eq!(result.totals.entries, count(2));
    assert_eq!(result.entries_examined, count(3));
    assert_eq!(result.largest_directories.len(), 1);
}

#[test]
fn the_boundary_list_is_bounded() {
    let tree = TempTree::new("boundary-bound");
    for index in 0..4 {
        tree.file(&format!("d{index}/other"), 10);
    }
    let limits = ScanLimits {
        max_recorded_boundaries: 1,
        ..ScanLimits::default()
    };
    let hook: MetadataHook = Box::new(|path: &Path, metadata: &mut RawMetadata| {
        if path.file_name() == Some(OsStr::new("other")) {
            metadata.device = None;
        }
    });
    let result: ScanResult = scan_with(
        &request(&tree.root, limits),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            metadata: Some(hook),
            ..Injection::default()
        },
    )
    .unwrap();

    assert_eq!(result.boundaries.len(), 1);
    assert_eq!(result.boundaries[0].device, None);
    assert_eq!(result.boundaries_omitted, count(3));
    assert_eq!(result.totals.files, count(0));
}

#[test]
fn metadata_that_is_not_valid_is_a_region_and_not_a_zero() {
    let tree = TempTree::new("inconsistent");
    tree.file("keep.bin", 30);
    tree.file("bad.bin", 60);

    for change in [
        (|metadata: &mut RawMetadata| metadata.size = -1) as fn(&mut RawMetadata),
        |metadata: &mut RawMetadata| metadata.blocks = -8,
        |metadata: &mut RawMetadata| metadata.blocks = i64::MAX,
    ] {
        let result: ScanResult = scan_injected(&tree.root, "bad.bin", change);
        assert_eq!(result.coverage, Coverage::Partial);
        assert_eq!(result.regions.len(), 1);
        assert_eq!(result.regions[0].path, lossless(&tree.path("bad.bin")));
        assert_eq!(result.regions[0].cause, RegionCause::InconsistentMetadata);
        assert_eq!(result.totals.logical_bytes, Bytes::new(30));
        assert_eq!(result.totals.files, count(1));
        assert_eq!(result.totals.entries, count(1));
        assert_eq!(result.largest_files.len(), 1);
    }
}

#[test]
fn a_field_that_overflows_keeps_the_other_fields() {
    let tree = TempTree::new("overflow");
    tree.file("huge-a", 1);
    tree.file("huge-b", 1);
    // Each file gets 2^63 allocated bytes. The sum of the two is above the
    // largest byte count.
    let hook: MetadataHook = Box::new(|path: &Path, metadata: &mut RawMetadata| {
        if path.file_name().is_some_and(|name| name != "overflow") {
            metadata.blocks = 1_i64 << 54;
        }
    });
    let result: ScanResult = scan_with(
        &request(&tree.root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            metadata: Some(hook),
            ..Injection::default()
        },
    )
    .unwrap();

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::Overflow);
    assert_eq!(result.regions[0].kind(), RegionKind::Incomplete);
    // The allocated total keeps its earlier value, and the second file still
    // adds its logical size, its entry, and its kind count.
    assert_eq!(result.totals.files, count(2));
    assert_eq!(result.totals.entries, count(2));
    assert_eq!(result.totals.logical_bytes, Bytes::new(2));
    assert_kind_counts_agree(&result);
    let root_allocated: u64 = fs::metadata(&tree.root).unwrap().blocks() * 512;
    assert_eq!(
        result.totals.allocated_bytes,
        Bytes::new((1_u64 << 63) + root_allocated)
    );
}

#[test]
fn a_hard_linked_object_whose_allocation_overflows_is_still_tracked() {
    let tree = TempTree::new("overflow-hardlink");
    for object in ["b", "c"] {
        let first: PathBuf = tree.file(&format!("{object}-1"), 1);
        fs::hard_link(&first, tree.path(&format!("{object}-2"))).unwrap();
    }
    // Each object gets 2^63 allocated bytes, so only one object fits the
    // allocated total. The other object keeps its other fields, its entry,
    // and its place in the hard-link set; one region records the overflow.
    let hook: MetadataHook = Box::new(|path: &Path, metadata: &mut RawMetadata| {
        if metadata.kind == EntryKind::File && path.file_name().is_some() {
            metadata.blocks = 1_i64 << 54;
        }
    });
    let result: ScanResult = scan_with(
        &request(&tree.root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            metadata: Some(hook),
            ..Injection::default()
        },
    )
    .unwrap();

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::Overflow);
    assert_eq!(result.shared_storage.hard_linked_objects, count(2));
    assert_eq!(
        result.shared_storage.hard_link_names_not_counted_again,
        count(2)
    );
    assert_eq!(result.totals.files, count(4));
    assert_eq!(result.totals.entries, count(4));
    assert_kind_counts_agree(&result);
}

#[cfg(target_os = "macos")]
#[test]
fn the_materialization_guard_changes_the_thread_policy_and_puts_it_back() {
    use super::native::{MaterializationOff, materialization_policy_of_this_thread};

    let before: libc::c_int = materialization_policy_of_this_thread();
    assert!(before >= 0);
    let guard = MaterializationOff::for_this_thread();
    // 1 is `IOPOL_MATERIALIZE_DATALESS_FILES_OFF`.
    assert_eq!(materialization_policy_of_this_thread(), 1);
    drop(guard);
    assert_eq!(materialization_policy_of_this_thread(), before);
}

#[test]
fn a_dataless_directory_is_not_opened() {
    let tree = TempTree::new("dataless");
    tree.file("cloud/inner.bin", 100);
    let result: ScanResult = scan_injected(&tree.root, "cloud", |metadata| {
        metadata.dataless = true;
    });

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::NotHydrated);
    assert_eq!(result.regions[0].kind(), RegionKind::Inaccessible);
    assert_eq!(result.totals.directories, count(1));
    assert_eq!(result.totals.files, count(0));
}

#[test]
fn compressed_and_sparse_files_are_evidence_of_non_exclusive_allocation() {
    let tree = TempTree::new("sparse");
    tree.file("packed.bin", 5_000);
    let sparse: PathBuf = tree.path("sparse.bin");
    fs::File::create(&sparse)
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();

    let result: ScanResult = scan_injected(&tree.root, "packed.bin", |metadata| {
        metadata.compressed = true;
    });
    let sparse_metadata: fs::Metadata = fs::metadata(&sparse).unwrap();

    assert_complete(&result);
    assert_eq!(result.shared_storage.compressed_files, count(1));
    assert_eq!(
        result.totals.logical_bytes,
        Bytes::new(5_000 + 8 * 1024 * 1024)
    );
    assert_eq!(
        result.totals.allocated_bytes,
        Bytes::new(expected(&tree.root).allocated)
    );
    let sparse_item: &LargeFile = result
        .largest_files
        .iter()
        .find(|file| file.path == lossless(&sparse))
        .unwrap();
    assert_eq!(sparse_item.logical_bytes, Bytes::new(8 * 1024 * 1024));
    assert_eq!(
        sparse_item.allocated_bytes,
        Bytes::new(sparse_metadata.blocks() * 512)
    );
    if sparse_metadata.blocks() * 512 < sparse_metadata.len() {
        // The filesystem made a sparse file.
        assert_eq!(
            result.shared_storage.files_allocated_below_logical,
            count(1)
        );
    }
}

#[test]
fn an_entry_that_is_not_a_file_a_directory_or_a_link_has_no_size() {
    let tree = TempTree::new("fifo");
    tree.file("keep.bin", 30);
    let fifo: PathBuf = tree.path("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|status| status.success()) {
        return;
    }

    let mut recorder = Recorder::default();
    let result: ScanResult = scan_observed(&tree.root, &mut recorder);

    assert_complete(&result);
    assert_eq!(result.totals.other_entries, count(1));
    assert_eq!(result.totals.entries, count(2));
    assert_eq!(result.totals.logical_bytes, Bytes::new(30));
    assert_kind_counts_agree(&result);
    assert!(
        recorder
            .entries
            .iter()
            .any(|entry| entry.0 == fifo && entry.1 == EntryKind::Other)
    );
}

#[test]
fn a_scan_cancelled_before_it_starts_has_no_measured_entry() {
    let tree = TempTree::new("cancel-early");
    tree.file("a.bin", 100);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let result: ScanResult = run_scan(
        &request(&tree.root, ScanLimits::default()),
        &cancel,
        &WallScanClock,
        &mut NoObserver,
    )
    .unwrap();

    assert_eq!(result.completion, ScanCompletion::Cancelled);
    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.entries_examined, count(0));
    assert_eq!(result.totals.entries, count(0));
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&tree.root));
    assert_eq!(result.regions[0].cause, RegionCause::Cancelled);
    assert_eq!(result.regions[0].kind(), RegionKind::Incomplete);
}

/// Cancels the scan when it leaves the first directory below the root.
struct CancelAfterFirstDirectory {
    cancel: CancellationToken,
}

impl ScanObserver for CancelAfterFirstDirectory {
    fn directory_finished(&mut self, directory: &DirectoryRecord<'_>) {
        if directory.depth == 1 {
            self.cancel.cancel();
        }
    }
}

#[test]
fn a_cancelled_scan_keeps_the_measured_part() {
    let tree = TempTree::new("cancel-mid");
    for directory in ["d1", "d2", "d3"] {
        for index in 0..5 {
            tree.file(&format!("{directory}/f{index}.bin"), 100);
        }
    }
    let cancel = CancellationToken::new();
    let mut observer = CancelAfterFirstDirectory {
        cancel: cancel.clone(),
    };

    let result: ScanResult = run_scan(
        &request(&tree.root, ScanLimits::default()),
        &cancel,
        &WallScanClock,
        &mut observer,
    )
    .unwrap();

    assert_eq!(result.completion, ScanCompletion::Cancelled);
    assert_eq!(result.coverage, Coverage::Partial);
    // The scan finished one directory of five files and then stopped.
    assert_eq!(result.totals.directories, count(1));
    assert_eq!(result.totals.files, count(5));
    assert_eq!(result.totals.logical_bytes, Bytes::new(500));
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&tree.root));
    assert_eq!(result.regions[0].cause, RegionCause::Cancelled);
    assert_eq!(result.largest_directories.len(), 1);
    assert_eq!(result.largest_directories[0].coverage, Coverage::Complete);
    assert_eq!(result.largest_files.len(), 5);
}

#[test]
fn a_directory_below_the_depth_limit_is_an_incomplete_region() {
    let tree = TempTree::new("depth");
    tree.file("a/b/c/deep.bin", 100);
    tree.file("a/near.bin", 20);

    let one = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 1,
            ..ScanLimits::default()
        },
    );
    assert_eq!(one.completion, ScanCompletion::Finished);
    assert_eq!(one.coverage, Coverage::Partial);
    assert_eq!(one.regions.len(), 1);
    assert_eq!(one.regions[0].path, lossless(&tree.path("a/b")));
    assert_eq!(one.regions[0].cause, RegionCause::DepthLimit);
    assert_eq!(one.regions[0].kind(), RegionKind::Incomplete);
    assert_eq!(one.totals.directories, count(2));
    assert_eq!(one.totals.logical_bytes, Bytes::new(20));
    // The directory above the region is partial.
    assert_eq!(one.largest_directories.len(), 1);
    assert_eq!(one.largest_directories[0].coverage, Coverage::Partial);

    let zero = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 0,
            ..ScanLimits::default()
        },
    );
    assert_eq!(zero.regions.len(), 1);
    assert_eq!(zero.regions[0].path, lossless(&tree.path("a")));
    assert_eq!(zero.totals.entries, count(1));
    assert_eq!(zero.largest_directories, []);

    let deep_enough = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 3,
            ..ScanLimits::default()
        },
    );
    assert_complete(&deep_enough);
    assert_eq!(deep_enough.totals.logical_bytes, Bytes::new(120));
}

#[test]
fn the_entry_limit_stops_the_scan() {
    let tree = TempTree::new("entries");
    for index in 0..10 {
        tree.file(&format!("f{index}.bin"), 100);
    }

    let stopped = scan_limited(
        &tree.root,
        ScanLimits {
            max_entries: count(4),
            ..ScanLimits::default()
        },
    );
    assert_eq!(stopped.completion, ScanCompletion::EntryLimitReached);
    assert_eq!(stopped.coverage, Coverage::Partial);
    assert_eq!(stopped.entries_examined, count(4));
    assert_eq!(stopped.totals.entries, count(4));
    assert_eq!(stopped.totals.logical_bytes, Bytes::new(400));
    assert_eq!(stopped.regions.len(), 1);
    assert_eq!(stopped.regions[0].path, lossless(&tree.root));
    assert_eq!(stopped.regions[0].cause, RegionCause::EntryLimit);

    // A limit equal to the number of names stops nothing.
    let exact = scan_limited(
        &tree.root,
        ScanLimits {
            max_entries: count(10),
            ..ScanLimits::default()
        },
    );
    assert_complete(&exact);
    assert_eq!(exact.totals.entries, count(10));
}

#[test]
fn the_lists_of_the_largest_items_are_bounded_and_ordered() {
    let tree = TempTree::new("largest");
    for index in 1..=10_usize {
        tree.file(&format!("d{index}/f{index}.bin"), index * 20_000);
    }

    let result = scan_limited(
        &tree.root,
        ScanLimits {
            max_largest_files: 3,
            max_largest_directories: 2,
            ..ScanLimits::default()
        },
    );
    assert_complete(&result);
    let files: Vec<Bytes> = result
        .largest_files
        .iter()
        .map(|file| file.logical_bytes)
        .collect();
    assert_eq!(
        files,
        [
            Bytes::new(200_000),
            Bytes::new(180_000),
            Bytes::new(160_000)
        ]
    );
    assert!(
        result
            .largest_files
            .windows(2)
            .all(|pair| pair[0].allocated_bytes >= pair[1].allocated_bytes)
    );
    let directories: Vec<LosslessPath> = result
        .largest_directories
        .iter()
        .map(|directory| directory.path.clone())
        .collect();
    assert_eq!(
        directories,
        [lossless(&tree.path("d10")), lossless(&tree.path("d9"))]
    );
    // The totals have each file, not only the listed files.
    assert_eq!(result.totals.logical_bytes, Bytes::new(55 * 20_000));

    let none = scan_limited(
        &tree.root,
        ScanLimits {
            max_largest_files: 0,
            max_largest_directories: 0,
            ..ScanLimits::default()
        },
    );
    assert_complete(&none);
    assert_eq!(none.largest_files, []);
    assert_eq!(none.largest_directories, []);
    assert_eq!(none.totals.logical_bytes, Bytes::new(55 * 20_000));
}

#[test]
fn the_region_list_is_bounded() {
    let tree = TempTree::new("regions");
    for index in 0..5 {
        tree.file(&format!("d{index}/sub/f.bin"), 10);
    }
    let result = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 1,
            max_recorded_regions: 2,
            ..ScanLimits::default()
        },
    );
    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 2);
    assert_eq!(result.regions_omitted, count(3));

    // With no recorded region the coverage is still partial.
    let unrecorded = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 1,
            max_recorded_regions: 0,
            ..ScanLimits::default()
        },
    );
    assert_eq!(unrecorded.coverage, Coverage::Partial);
    assert_eq!(unrecorded.regions, []);
    assert_eq!(unrecorded.regions_omitted, count(5));
}

#[test]
fn the_hard_link_set_is_bounded() {
    let tree = TempTree::new("hardlink-bound");
    for index in 0..3 {
        let first: PathBuf = tree.file(&format!("f{index}-a"), 4_096);
        fs::hard_link(&first, tree.path(&format!("f{index}-b"))).unwrap();
    }
    let result = scan_limited(
        &tree.root,
        ScanLimits {
            max_hard_link_objects: 1,
            ..ScanLimits::default()
        },
    );

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.shared_storage.hard_linked_objects, count(1));
    assert_eq!(
        result.shared_storage.hard_link_names_not_counted_again,
        count(1)
    );
    assert_eq!(result.shared_storage.hard_link_names_not_tracked, count(4));
    assert!(result.shared_storage.hard_linked_data_found());
    assert_eq!(result.regions.len(), 4);
    assert!(
        result
            .regions
            .iter()
            .all(|region| region.cause == RegionCause::HardLinkLimit)
    );
    // The names that are not tracked are not counted two times and are not
    // zero-size entries.
    assert_eq!(result.totals.files, count(2));
    assert_eq!(result.totals.logical_bytes, Bytes::new(4_096));
}

#[test]
fn a_limit_above_its_maximum_is_rejected() {
    let tree = TempTree::new("limits");
    let cases: [(ScanLimits, &str); 6] = [
        (
            ScanLimits {
                max_depth: super::MAX_DEPTH_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_depth",
        ),
        (
            ScanLimits {
                max_largest_files: super::MAX_LARGEST_ITEMS_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_largest_files",
        ),
        (
            ScanLimits {
                max_largest_directories: super::MAX_LARGEST_ITEMS_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_largest_directories",
        ),
        (
            ScanLimits {
                max_recorded_regions: super::MAX_RECORDED_REGIONS_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_recorded_regions",
        ),
        (
            ScanLimits {
                max_recorded_boundaries: super::MAX_RECORDED_REGIONS_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_recorded_boundaries",
        ),
        (
            ScanLimits {
                max_hard_link_objects: super::MAX_HARD_LINK_OBJECTS_LIMIT + 1,
                ..ScanLimits::default()
            },
            "max_hard_link_objects",
        ),
    ];
    for (limits, name) in cases {
        let error: ScanError = run_scan(
            &request(&tree.root, limits),
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap_err();
        assert!(matches!(error, ScanError::LimitTooLarge { field } if field == name));
    }
    ScanLimits::default().validate().unwrap();
}

#[test]
fn a_root_that_cannot_be_scanned_is_an_error() {
    let tree = TempTree::new("root-errors");
    let file: PathBuf = tree.file("plain.bin", 10);
    let run = |path: &Path| {
        run_scan(
            &request(path, ScanLimits::default()),
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
    };

    assert!(matches!(run(&file), Err(ScanError::RootNotDirectory)));
    let missing = run(&tree.path("missing")).unwrap_err();
    assert!(
        matches!(missing, ScanError::RootUnavailable(error) if error.raw_os_error() == Some(libc::ENOENT))
    );
}

fn volume_identity(device: DeviceNumber) -> VolumeIdentity {
    VolumeIdentity {
        volume_id: VolumeId::new("vol_test").unwrap(),
        mount_id: MountId::new("mount_test").unwrap(),
        mount_point: LosslessPath::from_bytes("/").unwrap(),
        device,
        filesystem_type: "apfs".to_owned(),
        volume_uuid: None,
        capacity_domain: CapacityDomainMembership::Unknown,
    }
}

#[test]
fn the_volume_identity_of_the_request_must_be_for_the_root_device() {
    let tree = TempTree::new("volume-identity");
    let device = DeviceNumber::new(i32::try_from(fs::metadata(&tree.root).unwrap().dev()).unwrap());
    let mut scan_request: ScanRequest = request(&tree.root, ScanLimits::default());
    let run = |scan_request: &ScanRequest| {
        run_scan(
            scan_request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
    };

    scan_request.volume = Some(volume_identity(device));
    let result: ScanResult = run(&scan_request).unwrap();
    assert_eq!(result.volume.identity, scan_request.volume);
    assert_eq!(result.volume.device, device);

    scan_request.volume = Some(volume_identity(DeviceNumber::new(
        device.get().wrapping_add(1),
    )));
    assert!(matches!(run(&scan_request), Err(ScanError::VolumeMismatch)));
}

#[test]
fn a_name_that_is_not_utf8_keeps_its_bytes() {
    // The path join keeps the bytes of a name on each filesystem.
    let mut path: Vec<u8> = b"/root/dir".to_vec();
    join_name(&mut path, 5, b"n\xff.bin\0");
    assert_eq!(path, b"/root/n\xff.bin");
    let joined: LosslessPath = LosslessPath::from_bytes(path.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&joined).unwrap(),
        json!({ "encoding": "hex", "value": "2f726f6f742f6eff2e62696e" })
    );
    // A root that ends with a separator gets no second separator.
    let mut at_root: Vec<u8> = b"/".to_vec();
    join_name(&mut at_root, 1, b"name");
    assert_eq!(at_root, b"/name");

    // APFS rejects a name that is not valid UTF-8. On a filesystem that
    // accepts it, the scan reports the exact bytes.
    let tree = TempTree::new("non-utf8");
    let name: &OsStr = OsStr::from_bytes(b"n\xff.bin");
    let file: PathBuf = tree.root.join(name);
    if fs::write(&file, [0_u8; 64]).is_err() {
        return;
    }
    let result: ScanResult = scan(&tree.root);
    assert_complete(&result);
    assert_eq!(result.totals.files, count(1));
    let listed: &LosslessPath = &result.largest_files[0].path;
    assert!(listed.as_bytes().ends_with(b"/n\xff.bin"));
    assert_eq!(listed.as_utf8(), None);
    assert_eq!(
        serde_json::to_value(listed).unwrap()["encoding"],
        json!("hex")
    );
    let restored: ScanResult =
        serde_json::from_value(serde_json::to_value(&result).unwrap()).unwrap();
    assert_eq!(restored, result);
}

/// A clock that gives a new known time for each call.
struct StepClock {
    calls: AtomicU64,
}

impl ScanClock for StepClock {
    fn now(&self) -> ScanTimestamp {
        let call: u64 = self.calls.fetch_add(1, Ordering::SeqCst);
        ScanTimestamp {
            wall: Some(
                WallTime::from_unix(1_800_000_000 + i64::try_from(call).unwrap(), 0).unwrap(),
            ),
            monotonic_ns: Some(MonotonicNanos::new(5_000 + call * 1_000)),
        }
    }
}

#[test]
fn the_result_has_the_times_of_the_clock_of_the_caller() {
    let tree = TempTree::new("clock");
    let clock = StepClock {
        calls: AtomicU64::new(0),
    };
    let result: ScanResult = run_scan(
        &request(&tree.root, ScanLimits::default()),
        &CancellationToken::new(),
        &clock,
        &mut NoObserver,
    )
    .unwrap();

    assert_eq!(clock.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        result.started.monotonic_ns,
        Some(MonotonicNanos::new(5_000))
    );
    assert_eq!(
        result.finished.monotonic_ns,
        Some(MonotonicNanos::new(6_000))
    );
    assert_eq!(
        result.started.wall,
        Some(WallTime::from_unix(1_800_000_000, 0).unwrap())
    );
    assert_eq!(
        result.finished.wall,
        Some(WallTime::from_unix(1_800_000_001, 0).unwrap())
    );
}

/// A clock that gives only a wall-clock time, one second later for each
/// call, and one time that goes back.
struct WallStepClock {
    calls: AtomicI64,
}

impl ScanClock for WallStepClock {
    fn now(&self) -> ScanTimestamp {
        let call: i64 = self.calls.fetch_add(1, Ordering::SeqCst);
        // The second call is one hour before the start.
        let seconds: i64 = if call == 1 { -3_600 } else { call };
        ScanTimestamp {
            wall: Some(WallTime::from_unix(1_800_000_000 + seconds, 0).unwrap()),
            monotonic_ns: None,
        }
    }
}

#[test]
fn the_longest_duration_stops_the_scan_on_the_clock_of_the_caller() {
    let tree = TempTree::new("deadline");
    for index in 0..10 {
        tree.file(&format!("f{index}.bin"), 100);
    }
    // Each call is 1,000 ns later. The calls before the names are at
    // 1,000, 2,000, 3,000, and 4,000 ns after the start, so the fourth
    // name is not read.
    let clock = StepClock {
        calls: AtomicU64::new(0),
    };
    let stopped: ScanResult = run_scan(
        &request(
            &tree.root,
            ScanLimits {
                max_duration: Some(Nanoseconds::new(3_500)),
                ..ScanLimits::default()
            },
        ),
        &CancellationToken::new(),
        &clock,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(stopped.completion, ScanCompletion::DeadlineReached);
    assert_eq!(stopped.coverage, Coverage::Partial);
    assert_eq!(stopped.entries_examined, count(3));
    assert_eq!(stopped.totals.entries, count(3));
    assert_eq!(stopped.totals.logical_bytes, Bytes::new(300));
    assert_eq!(stopped.regions.len(), 1);
    assert_eq!(stopped.regions[0].path, lossless(&tree.root));
    assert_eq!(stopped.regions[0].cause, RegionCause::Deadline);
    assert_eq!(stopped.regions[0].cause.kind(), RegionKind::Incomplete);
    // The start, four checks, and the finish.
    assert_eq!(clock.calls.load(Ordering::SeqCst), 6);
    assert_eq!(stopped.limits.max_duration, Some(Nanoseconds::new(3_500)));

    // A limit of zero stops the scan before the first name.
    let zero: ScanResult = run_scan(
        &request(
            &tree.root,
            ScanLimits {
                max_duration: Some(Nanoseconds::ZERO),
                ..ScanLimits::default()
            },
        ),
        &CancellationToken::new(),
        &StepClock {
            calls: AtomicU64::new(0),
        },
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(zero.completion, ScanCompletion::DeadlineReached);
    assert_eq!(zero.entries_examined, count(0));
    assert_eq!(zero.coverage, Coverage::Partial);

    // A limit above the duration of the scan stops nothing.
    let enough: ScanResult = run_scan(
        &request(
            &tree.root,
            ScanLimits {
                max_duration: Some(Nanoseconds::new(1_000_000)),
                ..ScanLimits::default()
            },
        ),
        &CancellationToken::new(),
        &StepClock {
            calls: AtomicU64::new(0),
        },
        &mut NoObserver,
    )
    .unwrap();
    assert_complete(&enough);
    assert_eq!(enough.totals.logical_bytes, Bytes::new(1_000));
}

#[test]
fn a_clock_with_only_a_wall_time_measures_the_longest_duration() {
    let tree = TempTree::new("deadline-wall");
    for index in 0..10 {
        tree.file(&format!("f{index}.bin"), 100);
    }
    // The calls before the names are at -3,600 s (counted as zero), 2 s,
    // and 3 s after the start: the limit of 2.5 s stops the scan before
    // the third name.
    let clock = WallStepClock {
        calls: AtomicI64::new(0),
    };
    let stopped: ScanResult = run_scan(
        &request(
            &tree.root,
            ScanLimits {
                max_duration: Some(Nanoseconds::new(2_500_000_000)),
                ..ScanLimits::default()
            },
        ),
        &CancellationToken::new(),
        &clock,
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(stopped.completion, ScanCompletion::DeadlineReached);
    assert_eq!(stopped.entries_examined, count(2));
    assert_eq!(stopped.regions[0].cause, RegionCause::Deadline);
}

#[test]
fn the_result_round_trips_as_json() {
    let tree = TempTree::new("json");
    tree.file("a/b.bin", 1_234);
    tree.file("a/deep/c.bin", 10);
    let first: PathBuf = tree.file("link-a", 2_000);
    fs::hard_link(&first, tree.path("link-b")).unwrap();
    let result = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 1,
            ..ScanLimits::default()
        },
    );

    let value: Value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["schema_version"], json!(12));
    assert_eq!(value["phase"], json!("final"));
    assert_eq!(value["directory_index"], Value::Null);
    assert_eq!(value["scan_id"], json!("scan_test"));
    // Each largest directory has the modification time of its object.
    let directory = &value["largest_directories"][0];
    assert!(directory["modified"].is_string(), "{directory}");
    // A scan with no classifier context says so; it does not report zero.
    assert_eq!(
        value["categories"],
        json!({"availability": "unavailable", "cause": "not_requested"})
    );
    assert_eq!(value["completion"], json!("finished"));
    assert_eq!(value["coverage"], json!("partial"));
    // Exact integer quantities are base-10 strings.
    assert_eq!(value["totals"]["logical_bytes"], json!("3234"));
    assert_eq!(value["totals"]["entries"], json!("5"));
    assert_eq!(value["shared_storage"]["hard_linked_objects"], json!("1"));
    assert_eq!(value["regions"][0]["cause"], json!("depth_limit"));
    assert_eq!(value["regions"][0]["native_errno"], Value::Null);
    assert_eq!(value["root"]["encoding"], json!("utf8"));
    assert_eq!(value["limits"]["max_depth"], json!(1));
    // No longest duration is a null, not zero.
    assert_eq!(value["limits"]["max_duration"], Value::Null);
    assert_eq!(value["limits"]["workers"], json!(1));
    assert!(value["largest_files"][0]["allocated_bytes"].is_string());
    assert!(value.get("exclusive_bytes").is_none());

    let restored: ScanResult = serde_json::from_value(value).unwrap();
    assert_eq!(restored, result);
}

#[test]
fn the_totals_are_observations_of_the_scan_scope() {
    let tree = TempTree::new("observations");
    tree.file("a.bin", 600);
    tree.file("locked/b.bin", 1);
    let result = scan_limited(
        &tree.root,
        ScanLimits {
            max_depth: 0,
            ..ScanLimits::default()
        },
    );
    let source = Source {
        adapter_id: AdapterId::new("svalnir.scan").unwrap(),
        adapter_revision: "1".to_owned(),
        native_api: "fstatat".to_owned(),
        native_field: "st_size".to_owned(),
        worker_id: WorkerId::new("worker_test").unwrap(),
    };
    let sample = Sample {
        sample_id: SampleId::new("sample_test").unwrap(),
        clock_domain: ClockDomainId::new("clock_test").unwrap(),
        boot_id: BootId::new("boot_test").unwrap(),
        collector_epoch: CollectorEpochId::new("collector_test").unwrap(),
        started_monotonic_ns: MonotonicNanos::new(1),
        finished_monotonic_ns: MonotonicNanos::new(2),
        captured_at: WallTime::UNIX_EPOCH,
    };

    let observations = result.observations(&source, &sample).unwrap();

    assert_eq!(
        observations.logical_bytes.metric_id.as_str(),
        "scan.logical_bytes"
    );
    assert_eq!(observations.logical_bytes.scope.kind, ScopeKind::Scan);
    assert_eq!(
        observations.logical_bytes.scope.identity_id.as_str(),
        "scan_test"
    );
    assert_eq!(observations.logical_bytes.value(), Some(&Bytes::new(600)));
    assert_eq!(observations.logical_bytes.coverage, Coverage::Partial);
    assert_eq!(
        observations.allocated_bytes.value(),
        Some(&result.totals.allocated_bytes)
    );
    assert_eq!(observations.entries.value(), Some(&count(2)));
    assert_eq!(observations.entries.unit, Unit::Entry);
    // The exclusive size is the private allocated bytes of the scan, with
    // the coverage of the scan.
    assert_eq!(
        observations.exclusive_bytes.value(),
        result.private_allocation.bytes.value().as_ref()
    );
    assert_eq!(observations.exclusive_bytes.coverage, Coverage::Partial);
}

#[test]
fn each_region_cause_has_a_class_and_a_stable_reason() {
    let causes: [(RegionCause, RegionKind, UnavailableReason); 12] = [
        (
            RegionCause::PermissionDenied,
            RegionKind::Inaccessible,
            UnavailableReason::PermissionDenied,
        ),
        (
            RegionCause::ReadFailed,
            RegionKind::Inaccessible,
            UnavailableReason::TransientFailure,
        ),
        (
            RegionCause::ResourceLimit,
            RegionKind::Inaccessible,
            UnavailableReason::TransientFailure,
        ),
        (
            RegionCause::NotHydrated,
            RegionKind::Inaccessible,
            UnavailableReason::NotCollected,
        ),
        (
            RegionCause::Disappeared,
            RegionKind::Changed,
            UnavailableReason::ResourceGone,
        ),
        (
            RegionCause::IdentityChanged,
            RegionKind::Changed,
            UnavailableReason::IdentityChanged,
        ),
        (
            RegionCause::InconsistentMetadata,
            RegionKind::Changed,
            UnavailableReason::InconsistentData,
        ),
        (
            RegionCause::DepthLimit,
            RegionKind::Incomplete,
            UnavailableReason::NotCollected,
        ),
        (
            RegionCause::EntryLimit,
            RegionKind::Incomplete,
            UnavailableReason::NotCollected,
        ),
        (
            RegionCause::Cancelled,
            RegionKind::Incomplete,
            UnavailableReason::NotCollected,
        ),
        (
            RegionCause::HardLinkLimit,
            RegionKind::Incomplete,
            UnavailableReason::NotCollected,
        ),
        (
            RegionCause::Overflow,
            RegionKind::Incomplete,
            UnavailableReason::Overflow,
        ),
    ];
    for (cause, kind, reason) in causes {
        assert_eq!(cause.kind(), kind);
        assert_eq!(cause.unavailable_reason(), reason);
    }
}

fn large_file(path: &str, allocated: u64, logical: u64) -> LargeFile {
    LargeFile {
        path: LosslessPath::from_bytes(path).unwrap(),
        logical_bytes: Bytes::new(logical),
        allocated_bytes: Bytes::new(allocated),
        link_count: count(1),
        object: svalnir_core::file::FileObjectEvidence {
            device: DeviceNumber::new(1),
            inode: svalnir_core::file::InodeNumber::new(1),
        },
        kind: svalnir_core::storage::FileKind::Other,
        modified: None,
        accessed: None,
        label: None,
        entries: None,
    }
}

#[test]
fn the_top_list_does_not_depend_on_the_order_of_its_input() {
    let items: [LargeFile; 5] = [
        large_file("/r/e", 100, 10),
        large_file("/r/b", 300, 10),
        large_file("/r/c", 300, 10),
        large_file("/r/a", 300, 20),
        large_file("/r/d", 200, 10),
    ];
    let paths = |order: &[usize]| -> Vec<String> {
        let mut list: TopList<LargeFile> = TopList::new(3);
        for index in order {
            list.offer(items[*index].clone());
        }
        list.into_largest_first()
            .iter()
            .map(|file| file.path.as_utf8().unwrap().to_owned())
            .collect()
    };

    // Allocated size first, then logical size, then the path.
    let wanted: [&str; 3] = ["/r/a", "/r/b", "/r/c"];
    assert_eq!(paths(&[0, 1, 2, 3, 4]), wanted);
    assert_eq!(paths(&[4, 3, 2, 1, 0]), wanted);
    assert_eq!(paths(&[2, 4, 0, 3, 1]), wanted);

    let mut empty: TopList<LargeFile> = TopList::new(0);
    empty.offer(items[0].clone());
    assert_eq!(empty.into_largest_first(), []);
}

/// A manual check on a directory that the developer selects, for example a
/// directory with APFS clones or with a mounted volume below it. The test
/// does nothing without `SVALNIR_SCAN_MANUAL_ROOT`.
#[test]
#[ignore = "manual check; set SVALNIR_SCAN_MANUAL_ROOT and optionally SVALNIR_SCAN_MANUAL_DEPTH"]
fn manual_scan_of_a_selected_root() {
    let Some(root) = std::env::var_os("SVALNIR_SCAN_MANUAL_ROOT") else {
        return;
    };
    let max_depth: u32 = std::env::var("SVALNIR_SCAN_MANUAL_DEPTH")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(ScanLimits::default().max_depth);
    let result = scan_limited(
        Path::new(&root),
        ScanLimits {
            max_depth,
            max_largest_files: 5,
            max_largest_directories: 5,
            max_recorded_regions: 20,
            ..ScanLimits::default()
        },
    );
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
}

/// Makes a file that has the apparent size of `i64::MAX` bytes in the
/// injected metadata. The file on the disk is small.
fn huge_logical_hook(names: &'static [&'static str]) -> MetadataHook {
    Box::new(move |path: &Path, metadata: &mut RawMetadata| {
        if metadata.kind == EntryKind::File
            && path
                .file_name()
                .is_some_and(|name| names.iter().any(|huge| name == OsStr::new(huge)))
        {
            metadata.size = i64::MAX;
        }
    })
}

fn scan_with_injection(root: &Path, limits: ScanLimits, injection: Injection) -> ScanResult {
    scan_with(
        &request(root, limits),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        injection,
    )
    .unwrap()
}

#[test]
fn a_logical_overflow_in_a_directory_keeps_the_allocation_and_the_count() {
    let tree = TempTree::new("logical-overflow");
    for name in ["huge1", "huge2", "huge3"] {
        tree.file(name, 1);
    }
    let result: ScanResult = scan_with_injection(
        &tree.root,
        ScanLimits::default(),
        Injection {
            metadata: Some(huge_logical_hook(&["huge1", "huge2", "huge3"])),
            ..Injection::default()
        },
    );

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::Overflow);
    // Two files fit the logical total, and the third keeps the earlier value.
    assert_eq!(result.totals.logical_bytes, Bytes::new(2 * i64::MAX as u64));
    assert_eq!(
        result.totals.allocated_bytes.get(),
        expected(&tree.root).allocated
    );
    assert_eq!(result.totals.entries, count(3));
    assert_eq!(result.totals.files, count(3));
    assert_kind_counts_agree(&result);
}

#[test]
fn a_logical_overflow_in_a_subtree_keeps_its_allocation_and_its_entries() {
    let tree = TempTree::new("subtree-overflow");
    tree.file("a/huge1", 1);
    tree.file("a/huge2", 1);
    tree.file("b/huge3", 1);
    tree.file("b/huge4", 1);
    let result: ScanResult = scan_with_injection(
        &tree.root,
        ScanLimits::default(),
        Injection {
            metadata: Some(huge_logical_hook(&["huge1", "huge2", "huge3", "huge4"])),
            ..Injection::default()
        },
    );

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].cause, RegionCause::Overflow);
    assert_eq!(
        result.totals.allocated_bytes.get(),
        expected(&tree.root).allocated
    );
    assert_eq!(result.totals.entries, count(6));
    assert_kind_counts_agree(&result);
}

#[test]
fn the_descriptor_budget_leaves_most_of_the_limit_to_the_process() {
    assert_eq!(budget_from_limit(1_024, Some(256)), 64);
    assert_eq!(budget_from_limit(3, Some(256)), 4);
    assert_eq!(budget_from_limit(1_024, Some(10_240)), 1_025);
    assert_eq!(budget_from_limit(1_024, None), 32);
    assert_eq!(budget_from_limit(0, Some(0)), 1);
}

#[test]
fn a_directory_deeper_than_the_descriptor_budget_is_a_resource_limit_region() {
    let tree = TempTree::new("descriptor-budget");
    tree.file("d1/d2/d3/d4/d5/deep.bin", 10);
    let result: ScanResult = scan_with_injection(
        &tree.root,
        ScanLimits::default(),
        Injection {
            descriptor_budget: Some(3),
            ..Injection::default()
        },
    );

    // The root, `d1`, and `d2` are open. `d3` is a name that the scan does
    // not open.
    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&tree.path("d1/d2/d3")));
    assert_eq!(result.regions[0].cause, RegionCause::ResourceLimit);
    assert_eq!(result.totals.directories, count(3));
    assert_eq!(result.totals.files, count(0));
}

#[test]
fn a_directory_that_is_already_open_on_the_stack_is_not_entered_again() {
    let tree = TempTree::new("cycle");
    tree.file("a/loop/inside.bin", 10);
    tree.file("keep.bin", 10);
    let root_inode: u64 = fs::metadata(&tree.root).unwrap().ino();
    // A bind mount cannot be made without rights. The injection gives the
    // directory `loop` the identity of the root, as a bind mount does.
    let same_as_root = move || -> MetadataHook {
        Box::new(move |path: &Path, metadata: &mut RawMetadata| {
            if path.file_name() == Some(OsStr::new("loop")) {
                metadata.inode = root_inode;
            }
        })
    };
    let result: ScanResult = scan_with_injection(
        &tree.root,
        ScanLimits::default(),
        Injection {
            metadata: Some(same_as_root()),
            opened: Some(same_as_root()),
            ..Injection::default()
        },
    );

    assert_eq!(result.coverage, Coverage::Partial);
    assert_eq!(result.regions.len(), 1);
    assert_eq!(result.regions[0].path, lossless(&tree.path("a/loop")));
    assert_eq!(result.regions[0].cause, RegionCause::IdentityChanged);
    assert_eq!(result.totals.files, count(1));
}

// The private allocated bytes (`docs/RESOURCE_MODEL.md` section 8). The
// tests make clones with `cp -c`, which calls `clonefile(2)`, in their own
// temporary directories on the volume of the temporary directory.

/// Clones `source` to `target` with `clonefile(2)`.
fn clone_file(source: &Path, target: &Path) {
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    let status = std::process::Command::new("/bin/cp")
        .arg("-c")
        .arg(source)
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success());
}

fn allocated_of(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().blocks() * 512
}

fn private_bytes(result: &ScanResult) -> u64 {
    result
        .private_allocation
        .bytes
        .value()
        .expect("the private allocated bytes are available")
        .get()
}

/// Scans with a changed private-size result for each file whose name is
/// `name`.
fn scan_private_injected(
    root: &Path,
    name: &'static str,
    change: impl Fn(&mut std::io::Result<PrivateAttributes>) + 'static,
) -> ScanResult {
    scan_private_hooked(
        root,
        Box::new(
            move |path: &Path, _: bool, result: &mut std::io::Result<PrivateAttributes>| {
                if path.file_name() == Some(OsStr::new(name)) {
                    change(result);
                }
            },
        ),
        None,
    )
}

fn scan_private_hooked(
    root: &Path,
    hook: PrivateHook,
    metadata: Option<MetadataHook>,
) -> ScanResult {
    scan_with(
        &request(root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            private: Some(hook),
            metadata,
            ..Injection::default()
        },
    )
    .unwrap()
}

fn shared_bytes(result: &ScanResult) -> u64 {
    result
        .private_allocation
        .complete_family_shared_bytes
        .value()
        .expect("the complete-family shared bytes are available")
        .get()
}

#[test]
fn a_file_without_clones_has_its_allocated_size_as_private_bytes() {
    let tree = TempTree::new("private-plain");
    tree.file("a.bin", 300_000);
    tree.file("d/b.bin", 5_000);

    let result: ScanResult = scan(&tree.root);

    assert_complete(&result);
    // APFS reports a private size for each file. A file that shares no
    // block has a private size equal to its allocated size.
    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
    assert_eq!(result.private_allocation.files_by_private_size, count(2));
    assert_eq!(result.private_allocation.clone_families, count(0));
}

#[test]
fn a_clone_family_inside_the_unit_counts_its_shared_blocks_one_time() {
    let tree = TempTree::new("private-clone-inside");
    let original: PathBuf = tree.file("a.bin", 1_048_576);
    let clone: PathBuf = tree.path("d/b.bin");
    clone_file(&original, &clone);

    let result: ScanResult = scan(&tree.root);

    assert_complete(&result);
    // The allocated total has the shared blocks two times.
    assert_eq!(
        result.totals.allocated_bytes.get(),
        expected(&tree.root).allocated
    );
    // The private allocated bytes have no shared block. The shared blocks
    // are in the complete-family shared bytes one time.
    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - allocated_of(&original) - allocated_of(&clone)
    );
    assert_eq!(shared_bytes(&result), allocated_of(&original));
    assert_eq!(result.private_allocation.clone_families, count(1));
    assert_eq!(result.private_allocation.clone_families_complete, count(1));
    assert_eq!(result.private_allocation.files_by_private_size, count(2));
}

#[test]
fn a_clone_with_a_member_outside_the_unit_adds_only_its_private_bytes() {
    let tree = TempTree::new("private-clone-outside");
    let original: PathBuf = tree.file("unit/a.bin", 1_048_576);
    clone_file(&original, &tree.path("outside/b.bin"));
    tree.file("unit/c.bin", 4_096);

    let unit: PathBuf = tree.path("unit");
    let result: ScanResult = scan(&unit);

    assert_complete(&result);
    // `a.bin` shares each block with the clone outside, so it adds zero.
    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - allocated_of(&original)
    );
    assert_eq!(shared_bytes(&result), 0);
    assert_eq!(result.private_allocation.clone_families, count(1));
    assert_eq!(result.private_allocation.clone_families_complete, count(0));
}

#[test]
fn a_clone_family_above_the_tracked_number_adds_only_private_bytes() {
    let tree = TempTree::new("private-clone-limit");
    let original: PathBuf = tree.file("a.bin", 1_048_576);
    let clone: PathBuf = tree.path("b.bin");
    clone_file(&original, &clone);

    let result: ScanResult = scan_with(
        &request(&tree.root, ScanLimits::default()),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
        Injection {
            clone_family_limit: Some(0),
            ..Injection::default()
        },
    )
    .unwrap();

    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - allocated_of(&original) - allocated_of(&clone)
    );
    assert_eq!(shared_bytes(&result), 0);
    assert_eq!(result.private_allocation.clone_families, count(0));
    assert_eq!(
        result.private_allocation.clone_families_not_tracked,
        count(2)
    );
}

#[test]
fn a_hard_linked_file_with_each_name_inside_counts_one_time() {
    let tree = TempTree::new("private-links-inside");
    let first: PathBuf = tree.file("a.bin", 200_000);
    tree.dir("d");
    fs::hard_link(&first, tree.path("d/b.bin")).unwrap();

    let result: ScanResult = scan(&tree.root);

    assert_complete(&result);
    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
    assert_eq!(
        result
            .private_allocation
            .hard_linked_objects_with_names_outside,
        count(0)
    );
    assert_eq!(result.private_allocation.files_by_private_size, count(1));
}

#[test]
fn a_hard_linked_file_with_a_name_outside_adds_zero_and_a_note() {
    let tree = TempTree::new("private-links-outside");
    let inside: PathBuf = tree.file("unit/a.bin", 200_000);
    tree.dir("outside");
    fs::hard_link(&inside, tree.path("outside/b.bin")).unwrap();

    let unit: PathBuf = tree.path("unit");
    let result: ScanResult = scan(&unit);

    assert_complete(&result);
    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - allocated_of(&inside)
    );
    assert_eq!(
        result
            .private_allocation
            .hard_linked_objects_with_names_outside,
        count(1)
    );
}

#[test]
fn a_compressed_file_adds_its_allocated_size() {
    let tree = TempTree::new("private-compressed");
    tree.file("packed.bin", 64_000);

    let result: ScanResult = scan_injected(&tree.root, "packed.bin", |metadata| {
        metadata.compressed = true;
    });

    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
    assert_eq!(result.private_allocation.files_by_allocated_size, count(1));
    assert_eq!(result.private_allocation.files_by_private_size, count(0));
}

#[test]
fn a_volume_that_does_not_report_the_private_size_makes_it_unavailable() {
    let tree = TempTree::new("private-unsupported");
    tree.file("a.bin", 10_000);
    tree.file("b.bin", 10_000);

    let result: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        if let Ok(attributes) = result {
            attributes.private_size = None;
            attributes.clone_id = None;
            attributes.clone_count = None;
        }
    });

    // The other totals stay; the private quantity is not a zero.
    assert_complete(&result);
    assert_eq!(
        result.private_allocation.bytes,
        PrivateBytes::Unavailable {
            cause: PrivateSizeUnavailable::NotReported
        }
    );
    let value: Value = serde_json::to_value(result.private_allocation).unwrap();
    assert_eq!(value["bytes"]["availability"], json!("unavailable"));
    assert_eq!(value["bytes"]["cause"], json!("not_reported"));
}

#[test]
fn a_failed_or_replaced_private_size_query_makes_it_unavailable() {
    let tree = TempTree::new("private-failed");
    tree.file("a.bin", 10_000);

    let denied: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        *result = Err(std::io::Error::from_raw_os_error(libc::EACCES));
    });
    let replaced: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        if let Ok(attributes) = result {
            attributes.file_id = attributes.file_id.map(|id| id ^ 1);
        }
    });
    let negative: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        if let Ok(attributes) = result {
            attributes.private_size = Some(-1);
        }
    });

    let cause = |result: &ScanResult| {
        if let PrivateBytes::Unavailable { cause } = result.private_allocation.bytes {
            Some(cause)
        } else {
            None
        }
    };
    assert_eq!(
        cause(&denied),
        Some(PrivateSizeUnavailable::PermissionDenied)
    );
    assert_eq!(
        cause(&replaced),
        Some(PrivateSizeUnavailable::IdentityChanged)
    );
    assert_eq!(
        cause(&negative),
        Some(PrivateSizeUnavailable::InconsistentValue)
    );
}

#[test]
fn a_private_size_above_the_allocated_size_adds_the_allocated_size() {
    let part = file_part(
        Ok(PrivateAttributes {
            file_id: Some(7),
            private_size: Some(9_000),
            clone_id: Some(3),
            clone_count: Some(2),
        }),
        7,
        Bytes::new(8_192),
        false,
    );
    assert_eq!(part, Ok(FilePart::Allocated(Bytes::new(8_192))));

    let shared = file_part(
        Ok(PrivateAttributes {
            file_id: Some(7),
            private_size: Some(4_096),
            clone_id: Some(3),
            clone_count: Some(2),
        }),
        7,
        Bytes::new(8_192),
        false,
    );
    assert_eq!(
        shared,
        Ok(FilePart::Private {
            private: Bytes::new(4_096),
            clone: Some(CloneShare {
                family: 3,
                members: 2,
                shared: Bytes::new(4_096),
            }),
        })
    );
}

#[test]
fn the_exclusive_observation_is_the_private_allocated_bytes() {
    let tree = TempTree::new("private-observation");
    tree.file("a.bin", 10_000);
    let source = Source {
        adapter_id: AdapterId::new("svalnir.scan").unwrap(),
        adapter_revision: "1".to_owned(),
        native_api: "getattrlistat".to_owned(),
        native_field: "ATTR_CMNEXT_PRIVATESIZE".to_owned(),
        worker_id: WorkerId::new("worker_test").unwrap(),
    };
    let sample = Sample {
        sample_id: SampleId::new("sample_test").unwrap(),
        clock_domain: ClockDomainId::new("clock_test").unwrap(),
        boot_id: BootId::new("boot_test").unwrap(),
        collector_epoch: CollectorEpochId::new("collector_test").unwrap(),
        started_monotonic_ns: MonotonicNanos::new(1),
        finished_monotonic_ns: MonotonicNanos::new(2),
        captured_at: WallTime::UNIX_EPOCH,
    };

    let measured: ScanResult = scan(&tree.root);
    let unsupported: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        if let Ok(attributes) = result {
            attributes.private_size = None;
        }
    });
    let available = measured.observations(&source, &sample).unwrap();
    let unavailable = unsupported.observations(&source, &sample).unwrap();

    assert_eq!(available.exclusive_bytes.kind, MetricKind::Estimate);
    assert_eq!(
        available.exclusive_bytes.value(),
        Some(&Bytes::new(private_bytes(&measured)))
    );
    assert_eq!(
        unavailable.exclusive_bytes.reading,
        Reading::Unavailable(UnavailableReason::Unsupported)
    );
}

#[test]
fn a_modified_clone_outside_keeps_the_shared_blocks_of_a_complete_family() {
    let tree = TempTree::new("private-modified-clone");
    let original: PathBuf = tree.file("unit/a.bin", 4 * 1_048_576);
    clone_file(&original, &tree.path("unit/b.bin"));
    clone_file(&original, &tree.path("unit/c.bin"));
    let outside: PathBuf = tree.path("outside/d.bin");
    clone_file(&original, &outside);
    // A write to one block gives the clone outside a new clone identity.
    // It still references the other blocks of the family.
    {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut file = fs::OpenOptions::new().write(true).open(&outside).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[0xa5_u8; 4_096]).unwrap();
        file.sync_all().unwrap();
    }

    let unit: PathBuf = tree.path("unit");
    let result: ScanResult = scan(&unit);

    assert_complete(&result);
    let members: u64 = allocated_of(&original)
        + allocated_of(&tree.path("unit/b.bin"))
        + allocated_of(&tree.path("unit/c.bin"));
    // The lower figure has none of the shared blocks, which the removal of
    // the unit does not free while `d.bin` exists.
    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - members
    );
    assert!(private_bytes(&result) < 1_048_576);
    // The family is complete in the unit, so the shared blocks are in the
    // complete-family shared bytes, which are not a reclaim figure.
    assert_eq!(result.private_allocation.clone_families_complete, count(1));
    assert_eq!(shared_bytes(&result), allocated_of(&original));
}

#[test]
fn a_kernel_that_refuses_the_clone_count_gets_a_request_without_it() {
    let tree = TempTree::new("private-einval");
    tree.file("a.bin", 10_000);
    tree.file("b.bin", 10_000);
    let calls = std::rc::Rc::new(Cell::new((0_u32, 0_u32)));
    let seen = std::rc::Rc::clone(&calls);

    let result: ScanResult = scan_private_hooked(
        &tree.root,
        Box::new(
            move |_: &Path, with_count: bool, result: &mut std::io::Result<PrivateAttributes>| {
                let (with, without) = seen.get();
                if with_count {
                    seen.set((with + 1, without));
                    *result = Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                } else {
                    seen.set((with, without + 1));
                }
            },
        ),
        None,
    );

    assert_complete(&result);
    // One refused call, then each file without the clone count.
    assert_eq!(calls.get(), (1, 2));
    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
    assert_eq!(result.private_allocation.files_by_private_size, count(2));

    let refused: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        *result = Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    });
    assert_eq!(
        refused.private_allocation.bytes,
        PrivateBytes::Unavailable {
            cause: PrivateSizeUnavailable::NotReported
        }
    );
    let unsupported: ScanResult = scan_private_injected(&tree.root, "a.bin", |result| {
        *result = Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    });
    assert_eq!(
        unsupported.private_allocation.bytes.value(),
        None,
        "ENOTSUP is not a zero"
    );
}

#[test]
fn an_entry_without_an_allocated_size_is_counted() {
    let tree = TempTree::new("private-fifo");
    tree.file("a.bin", 10_000);
    let status = std::process::Command::new("/usr/bin/mkfifo")
        .arg(tree.path("pipe"))
        .status()
        .unwrap();
    assert!(status.success());

    let result: ScanResult = scan(&tree.root);

    assert_complete(&result);
    assert_eq!(
        result.private_allocation.entries_without_allocated_size,
        count(1)
    );
    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
}

#[test]
fn a_family_member_with_no_shared_part_is_a_member_and_is_counted() {
    let tree = TempTree::new("private-no-shared");
    tree.file("a.bin", 10_000);
    tree.file("b.bin", 10_000);

    // Each file reports a family of two and a private size equal to its
    // allocated size, so its shared part is zero.
    let result: ScanResult = scan_private_hooked(
        &tree.root,
        Box::new(
            |_: &Path, _: bool, result: &mut std::io::Result<PrivateAttributes>| {
                if let Ok(attributes) = result {
                    attributes.clone_id = Some(77);
                    attributes.clone_count = Some(2);
                }
            },
        ),
        None,
    );

    assert_eq!(
        result.private_allocation.clone_members_without_shared_part,
        count(2)
    );
    assert_eq!(result.private_allocation.clone_families_complete, count(1));
    assert_eq!(private_bytes(&result), result.totals.allocated_bytes.get());
    assert_eq!(shared_bytes(&result), 0);
}

#[test]
fn a_compressed_member_of_a_clone_family_adds_zero_to_the_lower_figure() {
    let tree = TempTree::new("private-compressed-family");
    let original: PathBuf = tree.file("a.bin", 1_048_576);
    let clone: PathBuf = tree.path("b.bin");
    clone_file(&original, &clone);
    tree.file("single.bin", 64_000);

    let result: ScanResult = scan_private_hooked(
        &tree.root,
        Box::new(|_: &Path, _: bool, _: &mut std::io::Result<PrivateAttributes>| {}),
        Some(Box::new(|_: &Path, metadata: &mut RawMetadata| {
            if metadata.kind == EntryKind::File {
                metadata.compressed = true;
            }
        })),
    );
    let single: u64 = allocated_of(&tree.path("single.bin"));

    assert_complete(&result);
    // The clones add zero; the compressed file with a clone count of 1
    // adds its allocated size.
    assert_eq!(
        private_bytes(&result),
        result.totals.allocated_bytes.get() - allocated_of(&original) - allocated_of(&clone)
    );
    assert_eq!(shared_bytes(&result), allocated_of(&original));
    assert_eq!(result.private_allocation.files_by_allocated_size, count(1));
    assert!(single > 0);

    // A compressed file whose clone count is not known adds zero.
    let unknown: ScanResult = scan_private_hooked(
        &tree.root,
        Box::new(
            |path: &Path, _: bool, result: &mut std::io::Result<PrivateAttributes>| {
                if path.file_name() == Some(OsStr::new("single.bin"))
                    && let Ok(attributes) = result
                {
                    attributes.clone_count = None;
                }
            },
        ),
        Some(Box::new(|path: &Path, metadata: &mut RawMetadata| {
            if path.file_name() == Some(OsStr::new("single.bin")) {
                metadata.compressed = true;
            }
        })),
    );
    assert_eq!(
        unknown
            .private_allocation
            .compressed_files_with_unknown_sharing,
        count(1)
    );
    assert_eq!(
        private_bytes(&unknown),
        unknown.totals.allocated_bytes.get()
            - allocated_of(&original)
            - allocated_of(&clone)
            - single
    );
}

// The private allocated bytes of one file (`file_private_allocation`), for a
// rule unit that is one file.

fn inode_of(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().ino()
}

fn device_of(path: &Path) -> DeviceNumber {
    DeviceNumber::new(i32::try_from(fs::symlink_metadata(path).unwrap().dev()).unwrap())
}

fn private_of(path: &Path, inode: u64) -> PrivateAllocation {
    crate::scan::file_private_allocation(path, device_of(path.parent().unwrap()), inode)
}

#[test]
fn one_file_without_clones_has_its_allocated_size_as_private_bytes() {
    let tree = TempTree::new("file-private-plain");
    let file: PathBuf = tree.file("a.bin", 300_000);

    let result: PrivateAllocation = private_of(&file, inode_of(&file));

    assert_eq!(
        result.bytes.value().map(Bytes::get),
        Some(allocated_of(&file))
    );
    assert_eq!(
        result.complete_family_shared_bytes.value(),
        Some(Bytes::ZERO)
    );
    assert_eq!(result.files_by_private_size, count(1));
}

#[test]
fn one_file_with_a_clone_outside_has_only_its_private_bytes() {
    let tree = TempTree::new("file-private-clone");
    let file: PathBuf = tree.file("a.bin", 1_048_576);
    clone_file(&file, &tree.path("other/b.bin"));

    let result: PrivateAllocation = private_of(&file, inode_of(&file));

    // Each block is shared with the clone, and the family is not complete.
    assert_eq!(result.bytes.value(), Some(Bytes::ZERO));
    assert_eq!(
        result.complete_family_shared_bytes.value(),
        Some(Bytes::ZERO)
    );
    assert_eq!(result.clone_families, count(1));
    assert_eq!(result.clone_families_complete, count(0));
}

#[test]
fn one_file_with_a_second_name_adds_zero() {
    let tree = TempTree::new("file-private-link");
    let file: PathBuf = tree.file("a.bin", 64_000);
    fs::hard_link(&file, tree.path("b.bin")).unwrap();

    let result: PrivateAllocation = private_of(&file, inode_of(&file));

    assert_eq!(result.bytes.value(), Some(Bytes::ZERO));
    assert_eq!(result.hard_linked_objects_with_names_outside, count(1));
}

#[test]
fn one_file_with_another_inode_or_kind_is_an_identity_change() {
    let tree = TempTree::new("file-private-identity");
    let file: PathBuf = tree.file("a.bin", 4_096);
    let directory: PathBuf = tree.path("d");
    fs::create_dir(&directory).unwrap();
    let gone: PathBuf = tree.path("gone.bin");

    let cause = |result: PrivateAllocation| match result.bytes {
        PrivateBytes::Unavailable { cause } => Some(cause),
        PrivateBytes::Available { .. } => None,
    };
    assert_eq!(
        cause(private_of(&file, inode_of(&file) + 1)),
        Some(PrivateSizeUnavailable::IdentityChanged)
    );
    assert_eq!(
        cause(private_of(&directory, inode_of(&directory))),
        Some(PrivateSizeUnavailable::IdentityChanged)
    );
    assert_eq!(
        cause(private_of(&gone, 1)),
        Some(PrivateSizeUnavailable::IdentityChanged)
    );
    // The same inode on another device.
    let other: DeviceNumber = DeviceNumber::new(device_of(&file).get().wrapping_add(1));
    assert_eq!(
        cause(crate::scan::file_private_allocation(
            &file,
            other,
            inode_of(&file)
        )),
        Some(PrivateSizeUnavailable::IdentityChanged)
    );
}

#[test]
fn a_large_file_has_its_kind_and_its_two_times_as_separate_readings() {
    use std::fs::FileTimes;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let tree = TempTree::new("review");
    let video: PathBuf = tree.file("clip.MOV", 4_096);
    let modified: SystemTime = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let accessed: SystemTime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options()
        .write(true)
        .open(&video)
        .unwrap()
        .set_times(
            FileTimes::new()
                .set_modified(modified)
                .set_accessed(accessed),
        )
        .unwrap();
    tree.file("notes", 10);
    let result: ScanResult = scan(&tree.root);
    let clip = result
        .largest_files
        .iter()
        .find(|file| file.path == lossless(&video))
        .unwrap();
    assert_eq!(clip.kind, svalnir_core::storage::FileKind::Video);
    assert_eq!(clip.modified.unwrap().unix_seconds(), 1_600_000_000);
    // The scan reads metadata only, so the access time is the one that the
    // test set, not the time of the scan.
    assert_eq!(clip.accessed.unwrap().unix_seconds(), 1_700_000_000);
    let notes = result
        .largest_files
        .iter()
        .find(|file| file.path == lossless(&tree.path("notes")))
        .unwrap();
    assert_eq!(notes.kind, svalnir_core::storage::FileKind::Other);
}

fn installer_info(identifier: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{identifier}</string></dict></plist>\n"
    )
}

#[test]
fn special_items_have_labels_and_a_bundle_is_one_row() {
    use svalnir_core::storage::ItemLabel;

    let tree = TempTree::new("labels");
    tree.file("iPhone.ipsw", 8_192);
    tree.file("movie.mp4.crdownload", 4_096);
    tree.file("plain.bin", 4_096);
    tree.dir("Linux.utm/Data");
    tree.file("Linux.utm/Data/disk.img", 16_384);
    tree.file("Linux.utm/config.plist", 4_096);
    tree.dir("Linux.utm/Data/Nested.pvm");
    tree.file("Linux.utm/Data/Nested.pvm/inner.hdd", 4_096);
    tree.dir("big.dmg.download");
    tree.file("big.dmg.download/big.dmg", 4_096);
    for (app, info) in [
        (
            "Install macOS Test.app",
            installer_info("com.apple.InstallAssistant.macOSTest"),
        ),
        ("Other.app", installer_info("com.example.Other")),
        ("Broken.app", "<plist><dict><key>".to_owned()),
    ] {
        tree.dir(&format!("{app}/Contents/SharedSupport"));
        fs::write(tree.path(&format!("{app}/Contents/Info.plist")), info).unwrap();
        tree.file(&format!("{app}/Contents/SharedSupport/payload.dmg"), 4_096);
    }
    let result: ScanResult = scan(&tree.root);
    let row = |relative: &str| {
        result
            .largest_files
            .iter()
            .find(|file| file.path == lossless(&tree.path(relative)))
    };
    assert_eq!(
        row("iPhone.ipsw").unwrap().label,
        Some(ItemLabel::RestoreImage)
    );
    assert_eq!(
        row("movie.mp4.crdownload").unwrap().label,
        Some(ItemLabel::UnfinishedDownload)
    );
    assert_eq!(row("plain.bin").unwrap().label, None);
    assert_eq!(row("plain.bin").unwrap().entries, None);
    let machine = row("Linux.utm").unwrap();
    assert_eq!(machine.label, Some(ItemLabel::VirtualMachineBundle));
    assert_eq!(
        machine.kind,
        svalnir_core::storage::FileKind::VirtualMachine
    );
    assert_eq!(machine.entries, Some(count(5)));
    assert_eq!(machine.logical_bytes.get(), 24_576);
    assert!(row("Linux.utm/Data/disk.img").is_none());
    assert!(row("Linux.utm/Data/Nested.pvm").is_none());
    assert!(row("Linux.utm/Data/Nested.pvm/inner.hdd").is_none());
    assert_eq!(
        row("big.dmg.download").unwrap().label,
        Some(ItemLabel::UnfinishedDownload)
    );
    assert!(row("big.dmg.download/big.dmg").is_none());
    if cfg!(target_os = "macos") {
        assert_eq!(
            row("Install macOS Test.app").unwrap().label,
            Some(ItemLabel::MacosInstaller)
        );
        assert!(row("Install macOS Test.app/Contents/SharedSupport/payload.dmg").is_none());
    }
    assert!(row("Other.app").is_none());
    assert!(row("Other.app/Contents/SharedSupport/payload.dmg").is_some());
    assert!(row("Broken.app").is_none());
    assert!(row("Broken.app/Contents/SharedSupport/payload.dmg").is_some());
    let mut paths: Vec<&[u8]> = crate::client::cleanup::trash::recorded_paths(&result)
        .map(LosslessPath::as_bytes)
        .collect();
    let listed: usize = paths.len();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), listed, "a bundle row binds its path one time");
}

/// A tree with each kind of entry that the two listings measure: nested
/// folders, an empty folder, files of several sizes, hard links in two
/// folders, symbolic links, a FIFO, and an unreadable folder.
fn varied_tree() -> TempTree {
    let tree = TempTree::new("listing-parity");
    for folder in 0..6 {
        for file in 0..25 {
            tree.file(
                &format!("d{folder}/sub{}/f{file}.bin", file % 3),
                folder * 700 + file * 13,
            );
        }
    }
    tree.dir("empty");
    let first: PathBuf = tree.file("links/source.bin", 5_000);
    fs::hard_link(&first, tree.path("d1/second-name.bin")).unwrap();
    fs::hard_link(&first, tree.path("d4/third-name.bin")).unwrap();
    symlink("d0", tree.path("to-d0")).unwrap();
    symlink("absent", tree.path("dangling")).unwrap();
    let fifo = std::ffi::CString::new(tree.path("pipe").as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo` is a NUL-terminated path that lives for the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let locked: PathBuf = tree.dir("locked");
    tree.file("locked/hidden.bin", 10);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    tree
}

fn digest_of(result: &ScanResult) -> String {
    super::result_digest(result).unwrap().as_str().to_owned()
}

#[test]
fn the_two_listings_give_the_same_result() {
    let tree = varied_tree();
    let bulk: ScanResult = scan_listed(&tree.root, DirectoryListing::Bulk, &mut NoObserver);
    let readdir: ScanResult = scan_listed(&tree.root, DirectoryListing::Readdir, &mut NoObserver);
    assert_eq!(digest_of(&bulk), digest_of(&readdir));
    assert_eq!(bulk.totals, readdir.totals);
    assert_eq!(bulk.private_allocation, readdir.private_allocation);
    assert_eq!(bulk.shared_storage, readdir.shared_storage);
    assert_eq!(bulk.regions, readdir.regions);
    assert_eq!(bulk.largest_files, readdir.largest_files);
    assert_eq!(bulk.largest_directories, readdir.largest_directories);
    assert_eq!(bulk.totals.other_entries, count(1));
}

#[test]
fn a_volume_that_refuses_the_bulk_call_is_read_with_readdir() {
    use super::native::bulk_test_support::{FALLBACKS, REFUSE};

    let tree = varied_tree();
    let readdir: ScanResult = scan_listed(&tree.root, DirectoryListing::Readdir, &mut NoObserver);
    FALLBACKS.with(|count| count.set(0));
    REFUSE.with(|refuse| refuse.set(true));
    let refused: ScanResult = scan_listed(&tree.root, DirectoryListing::Bulk, &mut NoObserver);
    REFUSE.with(|refuse| refuse.set(false));
    assert_eq!(digest_of(&refused), digest_of(&readdir));
    // The root and each folder that the scan opened fell back; the
    // unreadable folder is not opened by a user without privilege.
    let denied: u64 = u64::try_from(
        refused
            .regions
            .iter()
            .filter(|region| region.cause == RegionCause::PermissionDenied)
            .count(),
    )
    .unwrap();
    // Another system has no bulk call and reads each directory with
    // `readdir` from the start.
    let expected: u64 = if cfg!(target_os = "macos") {
        refused.totals.directories.get() + 1 - denied
    } else {
        0
    };
    assert_eq!(FALLBACKS.with(Cell::get), expected);
}

/// [`varied_tree`] with a folder of more entries than two batches and hard
/// links in that folder, so that a batch has names of an object that is
/// already in the totals.
fn wide_tree() -> TempTree {
    let tree = varied_tree();
    for file in 0..150 {
        tree.file(&format!("wide/f{file:03}.bin"), file * 31 + 1);
    }
    let source: PathBuf = tree.path("wide/f007.bin");
    fs::hard_link(&source, tree.path("wide/g-second.bin")).unwrap();
    fs::hard_link(&source, tree.path("d2/g-third.bin")).unwrap();
    tree
}

fn scan_workers(
    root: &Path,
    listing: DirectoryListing,
    limits: ScanLimits,
    cancel: &CancellationToken,
    observer: &mut dyn ScanObserver,
) -> ScanResult {
    run_scan_with_listing(
        &request(root, limits),
        listing,
        cancel,
        &WallScanClock,
        observer,
    )
    .unwrap()
}

fn with_workers(workers: u32) -> ScanLimits {
    ScanLimits {
        workers,
        ..ScanLimits::default()
    }
}

/// Asserts that two results of one tree are equal in each measured part.
fn assert_same_result(first: &ScanResult, second: &ScanResult) {
    assert_eq!(digest_of(first), digest_of(second));
    assert_eq!(first.completion, second.completion);
    assert_eq!(first.coverage, second.coverage);
    assert_eq!(first.entries_examined, second.entries_examined);
    assert_eq!(first.totals, second.totals);
    assert_eq!(first.private_allocation, second.private_allocation);
    assert_eq!(first.shared_storage, second.shared_storage);
    assert_eq!(first.regions, second.regions);
    assert_eq!(first.regions_omitted, second.regions_omitted);
    assert_eq!(first.boundaries, second.boundaries);
    assert_eq!(first.largest_files, second.largest_files);
    assert_eq!(first.largest_directories, second.largest_directories);
    assert_eq!(first.categories, second.categories);
}

#[test]
fn the_worker_counts_give_the_same_result() {
    use super::batch::test_support::USED;

    let tree = wide_tree();
    for listing in [DirectoryListing::Bulk, DirectoryListing::Readdir] {
        let one: ScanResult = scan_workers(
            &tree.root,
            listing,
            with_workers(1),
            &CancellationToken::new(),
            &mut NoObserver,
        );
        assert_eq!(one.completion, ScanCompletion::Finished);
        USED.with(|count| count.set(0));
        for workers in [0, 2, 4, MAX_SCAN_WORKERS] {
            let many: ScanResult = scan_workers(
                &tree.root,
                listing,
                with_workers(workers),
                &CancellationToken::new(),
                &mut NoObserver,
            );
            assert_same_result(&one, &many);
            // The scan used the measurements of the pool.
            assert_eq!(
                USED.with(Cell::get) > 0,
                workers > 1,
                "{listing:?} {workers}"
            );
            USED.with(|count| count.set(0));
            // The saved bounds keep the count of the request.
            assert_eq!(many.limits.workers, workers);
        }
    }
}

#[test]
fn the_worker_counts_stop_at_the_same_entry() {
    let tree = wide_tree();
    // 70 names is in the second batch of the wide folder or of another
    // folder, so the limit is inside a batch.
    for max_entries in [1, 70, 200] {
        let limits = |workers: u32| ScanLimits {
            max_entries: count(max_entries),
            workers,
            ..ScanLimits::default()
        };
        let one: ScanResult = scan_workers(
            &tree.root,
            DirectoryListing::Bulk,
            limits(1),
            &CancellationToken::new(),
            &mut NoObserver,
        );
        let many: ScanResult = scan_workers(
            &tree.root,
            DirectoryListing::Bulk,
            limits(4),
            &CancellationToken::new(),
            &mut NoObserver,
        );
        assert_eq!(one.completion, ScanCompletion::EntryLimitReached);
        assert_eq!(one.entries_examined, count(max_entries));
        assert_same_result(&one, &many);
    }
}

/// Cancels the scan at a listed name and records the time of the cancel.
struct CancelAt {
    token: CancellationToken,
    at: u64,
    listed: u64,
    cancelled_at: Option<Instant>,
}

impl ScanObserver for CancelAt {
    fn entry_listed(&mut self, _path: &Path) {
        self.listed += 1;
        if self.listed == self.at {
            self.token.cancel();
            self.cancelled_at = Some(Instant::now());
        }
    }
}

#[test]
fn a_cancel_stops_each_worker_at_the_entry_of_one_worker() {
    let tree = wide_tree();
    let mut results: Vec<ScanResult> = Vec::new();
    for workers in [1, 4] {
        let token = CancellationToken::new();
        let mut observer = CancelAt {
            token: token.clone(),
            at: 90,
            listed: 0,
            cancelled_at: None,
        };
        let result: ScanResult = scan_workers(
            &tree.root,
            DirectoryListing::Bulk,
            with_workers(workers),
            &token,
            &mut observer,
        );
        // The scan returns only after the pool ended its work, and the
        // cancel latency budget of VALIDATION.md section 10 is 100 ms.
        let latency: Duration = observer.cancelled_at.unwrap().elapsed();
        assert!(latency < Duration::from_millis(100), "{latency:?}");
        assert_eq!(result.completion, ScanCompletion::Cancelled);
        // The name at which the cancel came is examined; the scan stops
        // before the next one.
        assert_eq!(result.entries_examined, count(90));
        results.push(result);
    }
    assert_same_result(&results[0], &results[1]);
}

#[test]
fn a_worker_count_above_the_maximum_is_refused() {
    let tree = TempTree::new("workers-limit");
    tree.file("a.bin", 10);
    let refused = run_scan(
        &request(&tree.root, with_workers(MAX_SCAN_WORKERS + 1)),
        &CancellationToken::new(),
        &WallScanClock,
        &mut NoObserver,
    );
    assert!(
        matches!(refused, Err(ScanError::LimitTooLarge { field: "workers" })),
        "{refused:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn each_pool_thread_turns_off_the_materialization_of_dataless_files() {
    use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};

    use super::native::materialization_policy_of_this_thread;

    let pool = super::batch::scan_pool(4).unwrap();
    let policies: Vec<libc::c_int> = pool.install(|| {
        (0..64)
            .into_par_iter()
            .map(|_| materialization_policy_of_this_thread())
            .collect()
    });
    // 1 is `IOPOL_MATERIALIZE_DATALESS_FILES_OFF`.
    assert!(policies.iter().all(|policy| *policy == 1), "{policies:?}");
    assert!(super::batch::scan_pool(1).is_none());
}

#[test]
fn kind_totals_equal_a_hand_count_and_each_list_keeps_its_bound() {
    use svalnir_core::storage::PersonalKind;

    use super::{KindBreakdown, KindUnavailable, MAX_LARGEST_ITEMS_LIMIT};

    let tree = TempTree::new("kinds");
    tree.file("a.mp4", 8_192);
    tree.file("b.MOV", 4_096);
    tree.file("c.mkv", 12_288);
    tree.file("Pictures/photo.png", 4_096);
    let song: PathBuf = tree.file("Music/song.mp3", 4_096);
    fs::hard_link(&song, tree.path("Music/again.mp3")).unwrap();
    tree.file("x.zip", 4_096);
    tree.file("tool.dmg", 8_192);
    tree.file("paper.pdf", 4_096);
    tree.file("notes.txt", 100);
    tree.file("model.gguf", 4_096);
    tree.file("Linux.utm/clip.mp4", 4_096);
    let allocated =
        |relative: &str| Bytes::new(fs::metadata(tree.path(relative)).unwrap().blocks() * 512);
    let sum = |names: &[&str]| {
        names.iter().fold(Bytes::ZERO, |total, name| {
            total.checked_add(allocated(name)).unwrap()
        })
    };

    let not_asked: ScanResult = scan(&tree.root);
    assert_eq!(not_asked.kinds, KindBreakdown::not_requested());

    let result: ScanResult = scan_limited(
        &tree.root,
        ScanLimits {
            kind_files: Some(2),
            ..ScanLimits::default()
        },
    );
    let totals = result.kinds.totals().unwrap();
    assert_eq!(
        totals.iter().map(|row| row.kind).collect::<Vec<_>>(),
        PersonalKind::ALL.to_vec()
    );
    let expected: [(PersonalKind, &[&str], u64); 6] = [
        (PersonalKind::Video, &["a.mp4", "b.MOV", "c.mkv"], 24_576),
        (PersonalKind::Image, &["Pictures/photo.png"], 4_096),
        (PersonalKind::Audio, &["Music/song.mp3"], 4_096),
        (PersonalKind::Archive, &["x.zip"], 4_096),
        (PersonalKind::InstallerImage, &["tool.dmg"], 8_192),
        (PersonalKind::Document, &["paper.pdf", "notes.txt"], 4_196),
    ];
    for (row, (kind, names, logical)) in totals.iter().zip(expected) {
        assert_eq!(row.kind, kind);
        assert_eq!(row.logical_bytes, Bytes::new(logical), "{kind:?}");
        assert_eq!(row.allocated_bytes, sum(names), "{kind:?}");
        assert_eq!(row.files, EntryCount::new(names.len() as u64), "{kind:?}");
        let listed: usize = names.len().min(2);
        assert_eq!(row.largest.len(), listed, "{kind:?}");
        assert_eq!(
            row.largest_omitted,
            EntryCount::new((names.len() - listed) as u64)
        );
    }
    let video: Vec<LosslessPath> = totals[0]
        .largest
        .iter()
        .map(|file| file.path.clone())
        .collect();
    assert_eq!(
        video,
        vec![lossless(&tree.path("c.mkv")), lossless(&tree.path("a.mp4"))]
    );

    let too_large = ScanLimits {
        kind_files: Some(MAX_LARGEST_ITEMS_LIMIT + 1),
        ..ScanLimits::default()
    };
    assert!(matches!(
        too_large.validate(),
        Err(ScanError::LimitTooLarge {
            field: "kind_files"
        })
    ));
    let overflow = KindBreakdown::Unavailable {
        cause: KindUnavailable::Overflow,
    };
    assert_eq!(overflow.totals(), None);
}
