//! `scan PATH [--save]` and `report --scan ID`.
//!
//! A scan reads metadata below one root and changes nothing below it.
//! `--save` writes the result to the catalog store in the state directory;
//! that is the only write of these commands, and it does not authorize a
//! cleanup. `report` reads a saved result.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use svalnir_agent::capacity::{BackupUnavailable, DeviceBackupReport, read_device_backups};
use svalnir_agent::client::storage::{
    FolderChoice, classifier_context, folder_choice_in_effect, newest_saved_scan,
};
use svalnir_agent::platform::memory::CollectionContext;
use svalnir_agent::platform::volume;
use svalnir_agent::scan::{
    CancellationToken, CategoryBreakdown, CategoryUnavailable, ConsentGate, DEFAULT_KIND_FILES,
    KindBreakdown, KindUnavailable, LargeFile, MAX_INDEXED_DIRECTORIES, NoObserver,
    PrivateAllocation, PrivateBytes, SCAN_RESULT_SCHEMA_VERSION, ScanClock, ScanCompletion,
    ScanError, ScanLimits, ScanObservations, ScanRequest, ScanResult, ScanTimestamp, WallScanClock,
    run_scan, user_scan_workers,
};
use svalnir_agent::store::{RetentionPolicy, ScanRecord, Store, StoreError};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{AdapterId, SampleId, ScanId};
use svalnir_core::observation::{Coverage, Observation, Sample, Source};
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::storage::{ClassifierContext, FileKind, is_installer_item};
use svalnir_core::time::WallTime;

use super::capacity::{self, CapacityRequest, CapacityView};
use super::session;
use super::trash::TrashView;
use super::{CommandFailure, Invocation};
use crate::cli::{FileReviewArgs, ProposalOption, ReportArgs, ScanArgs, ScanCommand};
use crate::environment::Environment;
use crate::host::Host;
use crate::interrupt::Interrupt;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction, Warning};
use crate::text::{escape, field, human_bytes, human_duration, put_line, table};

/// The number of entries of each list in the text form. The JSON form has
/// each recorded entry.
const TEXT_LIST_LIMIT: usize = 10;

/// The time between two checks of the interrupt flag during a scan.
const INTERRUPT_POLL: Duration = Duration::from_millis(50);

/// The statement of each scan result about authority.
const AUTHORITY_NOTE: &str = "A scan and a saved scan record do not authorize a cleanup. The allocated size is not exclusive size. The allocated size and the private size are not reclaimable size: a snapshot, a name outside the root, or an open file can keep blocks.";

/// The totals of a scan as observations of the `scan` scope.
#[derive(Debug, Clone, Serialize)]
struct ObservationsView {
    logical_bytes: Observation<Bytes>,
    allocated_bytes: Observation<Bytes>,
    exclusive_bytes: Observation<Bytes>,
    entries: Observation<EntryCount>,
}

impl From<ScanObservations> for ObservationsView {
    fn from(observations: ScanObservations) -> Self {
        Self {
            logical_bytes: observations.logical_bytes,
            allocated_bytes: observations.allocated_bytes,
            exclusive_bytes: observations.exclusive_bytes,
            entries: observations.entries,
        }
    }
}

/// Whether the result is in the catalog store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SaveState {
    /// `--save` was not given.
    NotRequested,
    /// The result is in the catalog store.
    Saved,
    /// The user interrupted the scan, so the result was not saved.
    NotSavedInterrupted,
    /// `--save` was given and the result was not saved. `save_detail` has the
    /// reason.
    NotSaved,
    /// The record was committed, and the read-back that checks it failed.
    /// `save_detail` has the reason. `svalnir report` can still read it, or
    /// it can fail for the same cause.
    SavedReadbackFailed,
    /// The result was saved, and the size limit of the catalog store then
    /// removed it. A report cannot read it.
    RemovedByRetention,
}

/// The result of `scan`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ScanView {
    scan: ScanResult,
    /// The totals as observations. `null` when the host gave no collection
    /// context or no monotonic time.
    observations: Option<ObservationsView>,
    save: SaveState,
    /// The reason for `not_saved` or `saved_readback_failed`.
    save_detail: Option<String>,
    /// Advisory findings of the save. They go to the envelope or to stderr.
    #[serde(skip)]
    warnings: Vec<Warning>,
    /// The error of the retention pass after the save, when it failed. The
    /// record stays saved.
    retention_error: Option<String>,
    /// The large files that match the filters of the review, when a filter
    /// is given.
    file_review: Option<FileReview>,
    note: &'static str,
}

/// The large files of a scan that match the filters of the review
/// (`docs/RESOURCE_MODEL.md` section 8, "Large-file review"). The access
/// time is shown for a person; it is not compared and permits nothing.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct FileReview {
    /// The kinds of the filter. Empty: each kind.
    kinds: Vec<FileKind>,
    /// The smallest allocated size of the filter.
    min_size: Option<Bytes>,
    /// The latest modification time of the filter: `--older-than` before
    /// the time of the command. A file with no modification time does not
    /// match.
    modified_before: Option<WallTime>,
    installers: bool,
    /// The matching files of `largest_files`, largest first. The list of a
    /// scan is bounded, so a matching file that is not in it is not here.
    files: Vec<LargeFile>,
}

impl FileReview {
    fn of(
        scan: &ScanResult,
        filter: &FileReviewArgs,
        now: WallTime,
        home: Option<&Path>,
    ) -> Option<Self> {
        if !filter.is_requested() {
            return None;
        }
        let modified_before: Option<WallTime> = filter.older_than.map(|age| {
            let age_s: i64 = i64::try_from(age.as_secs()).unwrap_or(i64::MAX);
            WallTime::from_unix(now.unix_seconds().saturating_sub(age_s), 0)
                .unwrap_or(WallTime::UNIX_EPOCH)
        });
        let files: Vec<LargeFile> = scan
            .largest_files
            .iter()
            .filter(|file| filter.kinds.is_empty() || filter.kinds.contains(&file.kind))
            .filter(|file| {
                filter
                    .min_size
                    .is_none_or(|size| file.allocated_bytes >= size)
            })
            .filter(|file| {
                modified_before
                    .is_none_or(|limit| file.modified.is_some_and(|modified| modified < limit))
            })
            .filter(|file| {
                !filter.installers
                    || is_installer_item(
                        file.path.as_bytes(),
                        file.label,
                        home.map(|home| home.as_os_str().as_bytes()),
                    )
            })
            .cloned()
            .collect();
        Some(Self {
            kinds: filter.kinds.clone(),
            min_size: filter.min_size,
            modified_before,
            installers: filter.installers,
            files,
        })
    }

    fn render(&self, out: &mut String) {
        let mut kinds: String = if self.kinds.is_empty() {
            "each kind".to_owned()
        } else {
            self.kinds
                .iter()
                .map(|kind| kind.id())
                .collect::<Vec<&str>>()
                .join(", ")
        };
        if self.installers {
            kinds.push_str(", installers only");
        }
        put_line!(
            out,
            "\nLarge files of the review ({kinds}{}{}): {} match",
            self.min_size.map_or_else(String::new, |size| format!(
                ", at least {}",
                human_bytes(size.get())
            )),
            self.modified_before
                .map_or_else(String::new, |time| format!(", modified before {time}")),
            self.files.len()
        );
        let time =
            |value: Option<WallTime>| value.map_or_else(|| "-".to_owned(), |time| time.to_string());
        let rows: Vec<Vec<String>> = self
            .files
            .iter()
            .map(|file| {
                vec![
                    human_bytes(file.allocated_bytes.get()),
                    file.kind.id().to_owned(),
                    file.label
                        .map_or_else(|| "-".to_owned(), |label| label.display_name().to_owned()),
                    time(file.modified),
                    time(file.accessed),
                    file.path.display_label(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["ALLOCATED", "KIND", "LABEL", "MODIFIED", "ACCESSED", "PATH"],
            &[true, false, false, false, false, false],
            &rows,
        ));
        out.push_str("  The access time is a reading for a review only; it permits nothing.\n");
    }
}

/// A saved scan record.
#[derive(Debug, Clone)]
pub(crate) struct SavedScan {
    scan: ScanResult,
    recorded_started_at: WallTime,
    recorded_finished_at: WallTime,
}

/// The result of `report`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReportView {
    /// The scan that `--scan` named. `null` without `--scan`.
    scan: Option<ScanResult>,
    /// The wall-clock times of the record in the catalog store. `null`
    /// without `--scan`.
    recorded_started_at: Option<WallTime>,
    recorded_finished_at: Option<WallTime>,
    /// The capacity of the startup data volume, its history, and the
    /// estimate of the time to a threshold.
    capacity: CapacityView,
    /// The Trash reading, labeled "in Trash" (`docs/RESOURCE_MODEL.md`
    /// section 7).
    trash: TrashView,
    /// The large files of the saved scan that match the filters of the
    /// review, when a filter is given.
    file_review: Option<FileReview>,
    /// The storage categories of the saved scan that `--scan` names, or of
    /// the newest saved scan, with its age. `null` with
    /// `storage_unavailable`.
    storage: Option<StorageView>,
    /// Why `storage` is `null`.
    storage_unavailable: Option<StorageUnavailable>,
    device_backups: Option<DeviceBackupReport>,
    note: &'static str,
}

/// The storage categories of one saved scan and its age
/// (`docs/INTERFACES.md` section 4, `report`). The categories describe the
/// files at the end of the scan, not now.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct StorageView {
    scan_id: ScanId,
    root: LosslessPath,
    finished_at: WallTime,
    /// The time from `finished_at` to the time of the command. `null` when
    /// the clock of the command is earlier than `finished_at`.
    age_ns: Option<Nanoseconds>,
    categories: CategoryBreakdown,
}

/// Why a report has no storage categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StorageUnavailable {
    /// The state directory has no catalog store.
    NoCatalogStore,
    /// The catalog store has no saved scan with the schema version of this
    /// build among its newest records.
    NoSavedScan,
    /// The catalog store cannot be read.
    CatalogStoreError,
}

impl StorageView {
    fn of(
        scan_id: ScanId,
        root: LosslessPath,
        finished_at: WallTime,
        categories: CategoryBreakdown,
        now: WallTime,
    ) -> Self {
        let age_ns: Option<Nanoseconds> =
            nanoseconds_between(finished_at, now).map(Nanoseconds::new);
        Self {
            scan_id,
            root,
            finished_at,
            age_ns,
            categories,
        }
    }

    fn render(&self, out: &mut String) {
        let age: String = self.age_ns.map_or_else(
            || "of no known age: the clock is earlier than the scan".to_owned(),
            |age| format!("{} ago", human_duration(age)),
        );
        put_line!(
            out,
            "\nStorage categories of the saved scan {} of {}, which finished at {} ({age}). The files can be different now.",
            self.scan_id,
            self.root.display_label(),
            self.finished_at
        );
        match &self.categories {
            CategoryBreakdown::Unavailable {
                cause: CategoryUnavailable::NotRequested,
            } => out.push_str("The saved scan has no storage categories.\n"),
            categories => render_breakdown(categories, out),
        }
    }
}

/// The nanoseconds from `earlier` to `later`, or `None` when `later` is
/// before `earlier`.
fn nanoseconds_between(earlier: WallTime, later: WallTime) -> Option<u64> {
    let nanos = |time: WallTime| -> i128 {
        i128::from(time.unix_seconds()) * 1_000_000_000 + i128::from(time.subsecond_nanoseconds())
    };
    u64::try_from(nanos(later) - nanos(earlier)).ok()
}

/// The storage part of a report: the saved scan of `--scan`, or the newest
/// saved scan of the catalog store at `catalog`. A report never creates the
/// store.
fn storage_part(
    saved: Option<&SavedScan>,
    catalog: Result<PathBuf, ErrorBody>,
    now: WallTime,
) -> (Option<StorageView>, Option<StorageUnavailable>) {
    if let Some(saved) = saved {
        return (
            Some(StorageView::of(
                saved.scan.scan_id.clone(),
                saved.scan.root.clone(),
                saved.recorded_finished_at,
                saved.scan.categories.clone(),
                now,
            )),
            None,
        );
    }
    let Ok(path) = catalog else {
        return (None, Some(StorageUnavailable::CatalogStoreError));
    };
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return (None, Some(StorageUnavailable::NoCatalogStore)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (None, Some(StorageUnavailable::NoCatalogStore));
        }
        Err(_) => return (None, Some(StorageUnavailable::CatalogStoreError)),
    }
    let Ok(store) = Store::open_read_only(&path) else {
        return (None, Some(StorageUnavailable::CatalogStoreError));
    };
    match newest_saved_scan(&store, None) {
        Ok(Some(newest)) => (
            Some(StorageView::of(
                newest.scan_id,
                newest.root,
                newest.finished_at,
                newest.result.categories,
                now,
            )),
            None,
        ),
        Ok(None) => (None, Some(StorageUnavailable::NoSavedScan)),
        Err(_) => (None, Some(StorageUnavailable::CatalogStoreError)),
    }
}

/// The serialized name of a plain enumeration value.
pub(super) fn wire_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}

/// The identity, the totals, and the coverage of a scan.
fn render_summary(result: &ScanResult, out: &mut String) {
    put_line!(
        out,
        "Scan {} of {}",
        result.scan_id,
        result.root.display_label()
    );
    field(out, "Completion", 14, &wire_name(&result.completion));
    field(out, "Coverage", 14, &escape(result.coverage.as_str()));
    if let Some(finished) = result.finished.wall {
        field(out, "Finished", 14, &finished.to_string());
    }
    if let Some(elapsed) = result.elapsed {
        field(out, "Elapsed", 14, &human_duration(elapsed));
    }
    let totals = &result.totals;
    field(
        out,
        "Entries",
        14,
        &format!(
            "{} measured ({} files, {} directories, {} symbolic links, {} other); {} names examined",
            totals.entries,
            totals.files,
            totals.directories,
            totals.symlinks,
            totals.other_entries,
            result.entries_examined
        ),
    );
    field(
        out,
        "Logical size",
        14,
        &human_bytes(totals.logical_bytes.get()),
    );
    field(
        out,
        "Allocated size",
        14,
        &human_bytes(totals.allocated_bytes.get()),
    );
    field(
        out,
        "Private size",
        14,
        &private_size_text(&result.private_allocation),
    );
    field(
        out,
        "Clone-shared",
        14,
        &shared_size_text(&result.private_allocation),
    );
    let shared = &result.shared_storage;
    field(
        out,
        "Shared storage",
        14,
        &format!(
            "{} hard-linked objects, {} compressed files, {} files allocated below their logical size",
            shared.hard_linked_objects,
            shared.compressed_files,
            shared.files_allocated_below_logical
        ),
    );
    if result.coverage != Coverage::Complete {
        out.push_str("  The totals are a sum of the measured part only.\n");
    }
}

/// The private allocated bytes of the root, with the evidence of the
/// calculation, or the cause that they are unavailable.
fn private_size_text(private: &PrivateAllocation) -> String {
    match private.bytes {
        PrivateBytes::Available { bytes } => format!(
            "{} lower figure, no shared block ({} files by private size, {} by allocated size, {} compressed with unknown sharing; {} hard-linked objects with a name outside; {} entries with no size)",
            human_bytes(bytes.get()),
            private.files_by_private_size,
            private.files_by_allocated_size,
            private.compressed_files_with_unknown_sharing,
            private.hard_linked_objects_with_names_outside,
            private.entries_without_allocated_size
        ),
        PrivateBytes::Unavailable { cause } => format!("unavailable ({})", cause.as_str()),
    }
}

/// The complete-family shared bytes, which are not a reclaim figure.
fn shared_size_text(private: &PrivateAllocation) -> String {
    match private.complete_family_shared_bytes {
        PrivateBytes::Available { bytes } => format!(
            "{} in {} of {} clone families with each member inside; not a reclaim figure, because a modified clone outside or a snapshot can hold these blocks",
            human_bytes(bytes.get()),
            private.clone_families_complete,
            private.clone_families
        ),
        PrivateBytes::Unavailable { cause } => format!("unavailable ({})", cause.as_str()),
    }
}

/// The largest directories and files.
fn render_largest(result: &ScanResult, out: &mut String) {
    if !result.largest_directories.is_empty() {
        out.push_str("\nLargest directories by allocated size\n");
        let rows: Vec<Vec<String>> = result
            .largest_directories
            .iter()
            .take(TEXT_LIST_LIMIT)
            .map(|directory| {
                vec![
                    human_bytes(directory.allocated_bytes.get()),
                    human_bytes(directory.logical_bytes.get()),
                    directory.entries.to_string(),
                    escape(directory.coverage.as_str()),
                    directory.path.display_label(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["ALLOCATED", "LOGICAL", "ENTRIES", "COVERAGE", "PATH"],
            &[true, true, true, false, false],
            &rows,
        ));
    }
    if !result.largest_files.is_empty() {
        out.push_str("\nLargest files by allocated size\n");
        let rows: Vec<Vec<String>> = result
            .largest_files
            .iter()
            .take(TEXT_LIST_LIMIT)
            .map(|file| {
                vec![
                    human_bytes(file.allocated_bytes.get()),
                    human_bytes(file.logical_bytes.get()),
                    file.link_count.to_string(),
                    file.label
                        .map_or_else(|| "-".to_owned(), |label| label.display_name().to_owned()),
                    file.path.display_label(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["ALLOCATED", "LOGICAL", "LINKS", "LABEL", "PATH"],
            &[true, true, true, false, false],
            &rows,
        ));
    }
}

/// The totals of each storage category and the largest recognized
/// locations.
fn render_categories(result: &ScanResult, out: &mut String) {
    render_breakdown(&result.categories, out);
}

/// The totals of each category of `categories` and the largest recognized
/// locations.
fn render_breakdown(categories: &CategoryBreakdown, out: &mut String) {
    match categories {
        CategoryBreakdown::Available {
            list_version,
            totals,
            locations,
            locations_omitted,
        } => {
            put_line!(
                out,
                "\nStorage categories (list version {list_version}); an attribution, not a reclaim figure"
            );
            let rows: Vec<Vec<String>> = totals
                .iter()
                .filter(|total| total.entries != EntryCount::ZERO || total.allocated_bytes != Bytes::ZERO)
                .map(|total| {
                    vec![
                        total.category.display_name().to_owned(),
                        human_bytes(total.allocated_bytes.get()),
                        human_bytes(total.logical_bytes.get()),
                        total.entries.to_string(),
                    ]
                })
                .collect();
            out.push_str(&table(
                &["CATEGORY", "ALLOCATED", "LOGICAL", "ENTRIES"],
                &[false, true, true, true],
                &rows,
            ));
            if !locations.is_empty() {
                put_line!(
                    out,
                    "\nRecognized locations: {} listed, {} more not listed",
                    locations.len(),
                    locations_omitted
                );
                let rows: Vec<Vec<String>> = locations
                    .iter()
                    .take(TEXT_LIST_LIMIT)
                    .map(|location| {
                        vec![
                            human_bytes(location.allocated_bytes.get()),
                            escape(&location.label),
                            escape(location.coverage.as_str()),
                            location.path.display_label(),
                        ]
                    })
                    .collect();
                out.push_str(&table(
                    &["ALLOCATED", "LOCATION", "COVERAGE", "PATH"],
                    &[true, false, false, false],
                    &rows,
                ));
                if locations.len() > TEXT_LIST_LIMIT {
                    out.push_str("  The JSON form has each listed location.\n");
                }
            }
        }
        CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::Inconsistent,
        } => out.push_str(
            "\nStorage categories: unavailable, because a sum of the categories is not the total of the scan.\n",
        ),
        CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::NotRequested,
        } => {}
    }
}

fn render_kinds(result: &ScanResult, out: &mut String) {
    match &result.kinds {
        KindBreakdown::Available { totals } => {
            out.push_str("\nPersonal files by kind; an attribution, not a reclaim figure\n");
            let rows: Vec<Vec<String>> = totals
                .iter()
                .map(|total| {
                    vec![
                        total.kind.display_name().to_owned(),
                        total.files.to_string(),
                        human_bytes(total.allocated_bytes.get()),
                        human_bytes(total.logical_bytes.get()),
                    ]
                })
                .collect();
            out.push_str(&table(
                &["KIND", "FILES", "ALLOCATED", "LOGICAL"],
                &[false, true, true, true],
                &rows,
            ));
            out.push_str("  The JSON form has the largest files of each kind.\n");
        }
        KindBreakdown::Unavailable {
            cause: KindUnavailable::Overflow,
        } => out.push_str("\nPersonal files by kind: unavailable, because a sum overflows.\n"),
        KindBreakdown::Unavailable {
            cause: KindUnavailable::NotRequested,
        } => {}
    }
}

/// The mount boundaries and the regions that the totals do not cover.
fn render_gaps(result: &ScanResult, out: &mut String) {
    if !result.boundaries.is_empty() || result.boundaries_omitted != EntryCount::ZERO {
        put_line!(
            out,
            "\nMount boundaries that the scan did not cross: {} listed, {} more not listed",
            result.boundaries.len(),
            result.boundaries_omitted
        );
        for boundary in result.boundaries.iter().take(TEXT_LIST_LIMIT) {
            put_line!(out, "  {}", boundary.path.display_label());
        }
    }
    if !result.regions.is_empty() || result.regions_omitted != EntryCount::ZERO {
        put_line!(
            out,
            "\nRegions that the totals do not fully cover: {} listed, {} more not listed",
            result.regions.len(),
            result.regions_omitted
        );
        let rows: Vec<Vec<String>> = result
            .regions
            .iter()
            .take(TEXT_LIST_LIMIT)
            .map(|region| {
                vec![
                    wire_name(&region.kind()),
                    match region.area {
                        Some(area) => {
                            format!("{} ({})", wire_name(&region.cause), area.display_name())
                        }
                        None => wire_name(&region.cause),
                    },
                    region.path.display_label(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["KIND", "CAUSE", "PATH"],
            &[false, false, false],
            &rows,
        ));
        if result.regions.len() > TEXT_LIST_LIMIT {
            out.push_str("  The JSON form has each listed region.\n");
        }
    }
}

/// Renders a scan result as text.
pub(crate) fn render_result(result: &ScanResult) -> String {
    let mut out = String::new();
    render_summary(result, &mut out);
    render_largest(result, &mut out);
    render_categories(result, &mut out);
    render_kinds(result, &mut out);
    render_gaps(result, &mut out);
    out
}

impl ScanView {
    pub(crate) fn render(&self) -> String {
        let mut out: String = render_result(&self.scan);
        if let Some(review) = &self.file_review {
            review.render(&mut out);
        }
        out.push('\n');
        match self.save {
            SaveState::NotRequested => {
                out.push_str(
                    "The result is not saved. Use `--save` to keep it for `svalnir report`.\n",
                );
            }
            SaveState::Saved => {
                put_line!(
                    out,
                    "Saved. Read it again with `svalnir report --scan {}`.",
                    self.scan.scan_id
                );
            }
            SaveState::NotSavedInterrupted => {
                out.push_str("The scan was interrupted, so the result is not saved.\n");
            }
            SaveState::NotSaved => {
                put_line!(
                    out,
                    "`--save` was given and the result is not saved: {}.",
                    escape(self.save_detail.as_deref().unwrap_or("no reason is known"))
                );
            }
            SaveState::SavedReadbackFailed => {
                put_line!(
                    out,
                    "Saved as `svalnir report --scan {}`, but the read-back of the record failed: {}.",
                    self.scan.scan_id,
                    escape(self.save_detail.as_deref().unwrap_or("no reason is known"))
                );
            }
            SaveState::RemovedByRetention => {
                out.push_str(
                    "The size limit of the catalog store removed the result after the save. `svalnir report` cannot read it.\n",
                );
            }
        }
        if let Some(error) = &self.retention_error {
            put_line!(
                out,
                "The retention of the catalog store failed: {}",
                escape(error)
            );
        }
        put_line!(out, "{AUTHORITY_NOTE}");
        out
    }

    /// The exit status: 130 for an interrupted scan, 4 for partial coverage.
    pub(crate) fn status(&self) -> ExitStatus {
        if self.scan.completion == ScanCompletion::Cancelled {
            ExitStatus::Interrupted
        } else if self.scan.coverage == Coverage::Complete {
            ExitStatus::Success
        } else {
            ExitStatus::Partial
        }
    }
}

impl ReportView {
    pub(crate) fn render(&self) -> String {
        let mut out: String = String::new();
        if let (Some(scan), Some(finished)) = (&self.scan, self.recorded_finished_at) {
            out = render_result(scan);
            if let Some(review) = &self.file_review {
                review.render(&mut out);
            }
            put_line!(
                out,
                "\nThis is a saved record from {finished}. The files can be different now."
            );
            put_line!(out, "{AUTHORITY_NOTE}");
            out.push('\n');
        }
        match (&self.storage, self.storage_unavailable) {
            (Some(storage), _) => {
                storage.render(&mut out);
                out.push('\n');
            }
            (None, Some(reason)) => {
                put_line!(
                    out,
                    "Storage categories: no saved scan to read ({}).\n",
                    wire_name(&reason)
                );
            }
            (None, None) => {}
        }
        self.capacity.render(&mut out);
        out.push('\n');
        self.trash.render(&mut out);
        if let Some(backups) = &self.device_backups {
            render_backups(backups, &mut out);
        }
        out
    }
}

fn render_backups(report: &DeviceBackupReport, out: &mut String) {
    match report {
        DeviceBackupReport::Available { backups, omitted } => {
            put_line!(
                out,
                "\nDevice backups: {} folders{}",
                backups.len(),
                if *omitted > 0 {
                    format!(", {omitted} more not listed")
                } else {
                    String::new()
                }
            );
            let known = |value: Option<String>| value.unwrap_or_else(|| "unknown".to_owned());
            let rows: Vec<Vec<String>> = backups
                .iter()
                .map(|backup| {
                    vec![
                        escape(&known(backup.device_name.clone())),
                        escape(&known(backup.system_version.clone())),
                        known(backup.last_backup.map(|time| time.to_string())),
                        escape(&backup.folder),
                    ]
                })
                .collect();
            if !rows.is_empty() {
                out.push_str(&table(
                    &["DEVICE", "SYSTEM", "LAST BACKUP", "FOLDER"],
                    &[false, false, false, false],
                    &rows,
                ));
            }
            out.push_str("  A device backup is personal data. This list permits nothing.\n");
        }
        DeviceBackupReport::Unavailable { cause, area } => {
            put_line!(
                out,
                "\nDevice backups: unavailable ({}{}).",
                wire_name(cause),
                if area.is_some() {
                    ", needs Full Disk Access"
                } else {
                    ""
                }
            );
        }
    }
}

/// The wall-clock time of the command, for the age filter of the review.
fn wall_now() -> WallTime {
    WallTime::try_from(SystemTime::now()).unwrap_or(WallTime::UNIX_EPOCH)
}

/// A scan clock that reads the clock of the collection context, so the
/// monotonic times of a scan are on the timeline of the other observations.
struct HostScanClock<'a>(&'a CollectionContext);

impl ScanClock for HostScanClock<'_> {
    fn now(&self) -> ScanTimestamp {
        let clock = self.0.clock();
        ScanTimestamp {
            wall: clock.wall_now().ok(),
            monotonic_ns: clock.monotonic_now().ok(),
        }
    }
}

/// Makes the identity of a new scan from the wall clock and the process ID.
fn generate_scan_id() -> Result<ScanId, ErrorBody> {
    let nanoseconds: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    ScanId::new(format!("scan_{nanoseconds:x}_{:x}", std::process::id())).map_err(|_| ErrorBody {
        code: "scan_identity_unavailable".into(),
        family: ErrorFamily::Native,
        stage: ErrorStage::Collection,
        message: "the scan identity cannot be made".to_owned(),
        fields: &[],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::None,
    })
}

pub(crate) fn scan_error(error: &ScanError) -> ErrorBody {
    let (code, family, next_action): (&'static str, ErrorFamily, NextAction) = match error {
        ScanError::RootPath(_) | ScanError::RootNotDirectory | ScanError::LimitTooLarge { .. } => (
            "invalid_scan_root",
            ErrorFamily::Request,
            NextAction::CorrectRequest,
        ),
        ScanError::RootUnavailable(source) if source.kind() == std::io::ErrorKind::NotFound => (
            "scan_root_not_found",
            ErrorFamily::Request,
            NextAction::CorrectRequest,
        ),
        ScanError::RootConsentRequired { .. } => {
            ("consent_required", ErrorFamily::Native, NextAction::None)
        }
        ScanError::RootUnavailable(_)
        | ScanError::RootNotHydrated
        | ScanError::RootDeviceUnsupported
        | ScanError::VolumeMismatch
        | ScanError::Unsupported => (
            "scan_root_unavailable",
            ErrorFamily::Native,
            NextAction::None,
        ),
    };
    let detail: String = match error {
        ScanError::RootUnavailable(source) => format!("{error}: {}", source.kind()),
        ScanError::RootConsentRequired { .. } => format!(
            "{error}, and this process does not have Full Disk Access; the scan does not open the area, so macOS shows no prompt"
        ),
        other => other.to_string(),
    };
    let stage: ErrorStage = if family == ErrorFamily::Request {
        ErrorStage::Arguments
    } else {
        ErrorStage::Collection
    };
    ErrorBody {
        code: code.into(),
        family,
        stage,
        message: format!("the scan did not start: {detail}; the command made no change"),
        fields: &["path"],
        operation_id: None,
        plan_id: None,
        next_action,
    }
}

fn store_error(error: &StoreError) -> ErrorBody {
    ErrorBody {
        code: "state_store_unavailable".into(),
        family: ErrorFamily::Recording,
        stage: ErrorStage::Storage,
        message: format!("the catalog store gave an error: {error}"),
        fields: &[],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::None,
    }
}

fn open_catalog_for_write(
    environment: &Environment,
) -> Result<(Store, Option<RetentionPolicy>), ErrorBody> {
    super::home::verify(environment)?;
    environment.create_state_directory()?;
    let (options, retention) =
        svalnir_agent::client::storage::effective_catalog_limits(&environment.state_directory()?)
            .map_err(|message| ErrorBody {
            code: "catalog_limits_unavailable".into(),
            family: ErrorFamily::Recording,
            stage: ErrorStage::Storage,
            message,
            fields: &[],
            operation_id: None,
            plan_id: None,
            next_action: NextAction::None,
        })?;
    Store::open(&environment.catalog_path()?, &options)
        .map(|store| (store, retention))
        .map_err(|error| store_error(&error))
}

/// Stops the watcher when the scan ends, also when the scan panics.
/// The scope joins the watcher before it passes a panic on, so a flag
/// that only a normal return sets would leave the process waiting.
struct Finish<'a>(&'a AtomicBool);
impl Drop for Finish<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Runs the scan and stops it when the user interrupts.
fn run_with_interrupt(
    request: &ScanRequest,
    clock: &dyn ScanClock,
    interrupt: &Interrupt,
) -> Result<ScanResult, ScanError> {
    interrupt.arm();
    let cancel = CancellationToken::new();
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !finished.load(Ordering::SeqCst) {
                if interrupt.is_requested() {
                    cancel.cancel();
                    return;
                }
                std::thread::sleep(INTERRUPT_POLL);
            }
        });
        let _finish = Finish(&finished);
        run_scan(request, &cancel, clock, &mut NoObserver)
    })
}

/// The totals of the scan as observations, when the host gives the context.
fn observations(result: &ScanResult, host: Option<&Host>) -> Option<ObservationsView> {
    let identity = host?.context().identity();
    let started = result.started.monotonic_ns?;
    let finished = result.finished.monotonic_ns?;
    if finished < started {
        return None;
    }
    let sample = Sample {
        sample_id: SampleId::new(format!("sample_{}", result.scan_id)).ok()?,
        clock_domain: identity.clock_domain.clone(),
        boot_id: identity.boot_id.clone(),
        collector_epoch: identity.collector_epoch.clone(),
        started_monotonic_ns: started,
        finished_monotonic_ns: finished,
        captured_at: result.finished.wall?,
    };
    let source = Source {
        adapter_id: AdapterId::new("svalnir.scan").ok()?,
        adapter_revision: "1".to_owned(),
        native_api: "fstatat".to_owned(),
        native_field: "st_size, st_blocks".to_owned(),
        worker_id: identity.worker_id.clone(),
    };
    result
        .observations(&source, &sample)
        .ok()
        .map(ObservationsView::from)
}

/// The context of the storage classifier: the home directory of the
/// account record (or `HOME` when the record cannot be read), the user, and
/// the search roots and layouts of `[cleanup.projects]` of the configuration
/// proposal (or the template). A configuration that is not valid gives no
/// search root and no configured layout, with a warning.
fn storage_context(environment: &Environment, warnings: &mut Vec<Warning>) -> ClassifierContext {
    let account = environment.seams.account_source();
    let home: Option<PathBuf> = match account.home_directory() {
        Ok(Some(home)) => Some(home),
        _ => environment.home.clone(),
    };
    let config = match super::config::load(environment, &ProposalOption { config: None }, true)
        .and_then(|proposal| super::config::validated(&proposal))
    {
        Ok(config) => Some(config),
        Err(error) => {
            warnings.push(Warning {
                code: "categories_without_configuration".into(),
                message: format!(
                    "the configuration is not usable ({}); the storage categories use no search root and no configured layout",
                    error.message
                ),
            });
            None
        }
    };
    classifier_context(home.as_deref(), session::current_uid(), config.as_ref())
}

/// The consent gate of a scan: the home directory of the account record (or
/// `HOME` when the record cannot be read) and the Full Disk Access state of
/// this process. With no known home directory, there is no gate.
fn account_home(environment: &Environment) -> Option<PathBuf> {
    match environment.seams.account_source().home_directory() {
        Ok(Some(home)) => Some(home),
        _ => environment.home.clone(),
    }
}

pub(crate) fn required_gate(environment: &Environment) -> Result<ConsentGate, ErrorBody> {
    consent_gate(environment).ok_or_else(|| {
        ErrorBody::new(
            "home_not_known",
            ErrorFamily::Native,
            ErrorStage::Collection,
            "the home directory is not known",
        )
    })
}

pub(crate) fn consent_gate(environment: &Environment) -> Option<ConsentGate> {
    let home: PathBuf = account_home(environment)?;
    // The choice of `[scan].guarded_folders` of the revision in effect;
    // with no choice, or a choice that cannot be read, each guarded folder
    // is left out (`docs/POLICY_SPEC.md` section 3).
    let left_out = environment
        .state_directory()
        .ok()
        .and_then(|directory| folder_choice_in_effect(&directory).ok())
        .unwrap_or(FolderChoice::NotChosen)
        .left_out();
    Some(ConsentGate {
        home: LosslessPath::from_path(&home).ok()?,
        full_disk_access: environment.seams.full_disk_access(),
        left_out,
    })
}

/// Scans `root` and, with `save`, records the result. `max_duration` is the
/// longest duration of the scan (`ScanLimits::max_duration`), and `workers`
/// its worker count (`ScanLimits::workers`).
#[expect(
    clippy::too_many_lines,
    reason = "one scan with its request, save, and output"
)]
pub(crate) fn scan_root(
    root: &Path,
    save: bool,
    max_duration: Option<Nanoseconds>,
    workers: u32,
    environment: &Environment,
) -> Result<ScanView, ErrorBody> {
    let lossless: LosslessPath =
        LosslessPath::from_path(root).map_err(|error| scan_error(&ScanError::RootPath(error)))?;
    let scan_id: ScanId = generate_scan_id()?;
    let consent = required_gate(environment)?;
    // The store is opened before the scan, so that a store that is not
    // writable fails before the work and not after it.
    // A root that is not a directory cannot be scanned, so nothing is created
    // for it.
    let mut store = if save && root.is_dir() {
        Some(open_catalog_for_write(environment)?)
    } else {
        None
    };
    // The scanner is portable. The collection context is not, so its absence
    // removes only the monotonic times and the observation envelope.
    let host: Option<Host> = Host::open().ok();
    let host_clock: Option<HostScanClock<'_>> =
        host.as_ref().map(|host| HostScanClock(host.context()));
    let clock: &dyn ScanClock = match &host_clock {
        Some(clock) => clock,
        None => &WallScanClock,
    };
    let mut warnings: Vec<Warning> = Vec::new();
    let mut request = ScanRequest {
        scan_id,
        root: lossless.clone(),
        limits: ScanLimits {
            max_duration,
            workers,
            // A saved scan keeps the directory index for the Storage screen
            // (`docs/RESOURCE_MODEL.md` section 8, "Directory index").
            max_indexed_directories: if save { MAX_INDEXED_DIRECTORIES } else { 0 },
            kind_files: Some(DEFAULT_KIND_FILES),
            ..ScanLimits::default()
        },
        volume: volume::volume_at(root).ok().map(|mounted| mounted.identity),
        categories: Some(storage_context(environment, &mut warnings)),
        consent: Some(consent),
        deferred: Vec::new(),
    };
    let result: ScanResult = match run_with_interrupt(&request, clock, &environment.interrupt) {
        // The identity is evidence, not a requirement: scan without it.
        Err(ScanError::VolumeMismatch) => {
            request.volume = None;
            run_with_interrupt(&request, clock, &environment.interrupt)
        }
        other => other,
    }
    .map_err(|error| scan_error(&error))?;

    let mut save_state: SaveState = SaveState::NotRequested;
    let mut save_detail: Option<String> = None;
    if save && store.is_none() {
        save_state = SaveState::NotSaved;
        save_detail = Some("the root is not a directory, so no store was opened".to_owned());
    }
    let mut retention_error: Option<String> = None;
    if let Some((store, retention)) = &mut store {
        if result.completion == ScanCompletion::Cancelled {
            save_state = SaveState::NotSavedInterrupted;
        } else {
            let now: WallTime =
                WallTime::try_from(SystemTime::now()).unwrap_or(WallTime::UNIX_EPOCH);
            let record: ScanRecord = svalnir_agent::client::storage::scan_record(&result, now)
                .map_err(|_| ErrorBody {
                    code: "scan_record_not_encoded".into(),
                    family: ErrorFamily::Recording,
                    stage: ErrorStage::Storage,
                    message: "the scan result cannot be encoded; it is not saved".to_owned(),
                    fields: &[],
                    operation_id: None,
                    plan_id: None,
                    next_action: NextAction::None,
                })?;
            svalnir_agent::client::storage::insert_with_index(
                store,
                &record,
                &svalnir_agent::client::storage::index_rows(&result),
            )
            .map_err(|error| store_error(&error))?;
            // The record is committed. A retention failure does not undo it,
            // and the size rule of the retention can remove the new record.
            if let Some(retention) = retention
                && let Err(error) = store.apply_retention(now, retention)
            {
                retention_error = Some(error.to_string());
            }
            save_state = match store.scan(&record.scan_id) {
                Ok(Some(_)) => SaveState::Saved,
                Ok(None) => SaveState::RemovedByRetention,
                // The record is committed, so the scan result is not dropped.
                Err(error) => {
                    let detail: String = store_error(&error).message;
                    warnings.push(Warning {
                        code: "save_readback_failed".into(),
                        message: format!(
                            "the scan record was saved, but reading it back failed: {detail}"
                        ),
                    });
                    save_detail = Some(detail);
                    SaveState::SavedReadbackFailed
                }
            };
        }
    }
    Ok(ScanView {
        observations: observations(&result, host.as_ref()),
        scan: result,
        save: save_state,
        save_detail,
        warnings,
        retention_error,
        file_review: None,
        note: AUTHORITY_NOTE,
    })
}

/// Reads a saved scan.
pub(crate) fn load_report(scan: &str, environment: &Environment) -> Result<SavedScan, ErrorBody> {
    let scan_id: ScanId = ScanId::new(scan).map_err(|_| ErrorBody {
        code: "invalid_scan_id".into(),
        family: ErrorFamily::Request,
        stage: ErrorStage::Arguments,
        message: "the scan ID is not valid; use the ID that `svalnir scan --save` printed"
            .to_owned(),
        fields: &["scan"],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::CorrectRequest,
    })?;
    let not_found = || {
        ErrorBody {
        code: "scan_not_found".into(),
        family: ErrorFamily::Evidence,
        stage: ErrorStage::Storage,
        message: "no saved scan has this ID: the scan was not saved, or the retention removed it; the command made no change".to_owned(),
        fields: &["scan"],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::RefreshObservation,
    }
    };
    let path: PathBuf = environment.catalog_path()?;
    // A report does not create the store. Only a missing file is "no saved
    // scan"; another error is a state directory or store problem.
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(not_found()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(not_found()),
        Err(error) => {
            return Err(ErrorBody {
                code: "state_store_unavailable".into(),
                family: ErrorFamily::Recording,
                stage: ErrorStage::Storage,
                message: format!("the catalog store cannot be inspected: {}", error.kind()),
                fields: &[],
                operation_id: None,
                plan_id: None,
                next_action: NextAction::None,
            });
        }
    }
    let store: Store = Store::open_read_only(&path).map_err(|error| store_error(&error))?;
    let record: ScanRecord = store
        .scan(&scan_id)
        .map_err(|error| store_error(&error))?
        .ok_or_else(not_found)?;
    let unreadable = |message: String| ErrorBody {
        code: "scan_record_unreadable".into(),
        family: ErrorFamily::Recording,
        stage: ErrorStage::Storage,
        message,
        fields: &["scan"],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::RefreshObservation,
    };
    // A record of another schema version is refused: there is no
    // migration of a saved scan.
    let version: Option<u64> = serde_json::from_str::<serde_json::Value>(&record.result_json)
        .ok()
        .and_then(|value| {
            value
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
        });
    if version != Some(u64::from(SCAN_RESULT_SCHEMA_VERSION)) {
        return Err(unreadable(format!(
            "the saved scan record has the schema version {}, and this build reads only version {SCAN_RESULT_SCHEMA_VERSION}; scan again with `svalnir scan --save`",
            version.map_or_else(
                || "of no known value".to_owned(),
                |version| version.to_string()
            )
        )));
    }
    let result: ScanResult = serde_json::from_str(&record.result_json).map_err(|_| {
        unreadable("the saved scan record is not readable by this build".to_owned())
    })?;
    Ok(SavedScan {
        scan: result,
        recorded_started_at: record.started_at,
        recorded_finished_at: record.finished_at,
    })
}

/// Reads the result of a saved scan, for a cleanup plan.
pub(crate) fn load_scan(scan: &str, environment: &Environment) -> Result<ScanResult, ErrorBody> {
    load_report(scan, environment).map(|report| report.scan)
}

pub(crate) fn scan(
    arguments: &ScanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let path: &PathBuf = match (&arguments.command, &arguments.path) {
        (Some(ScanCommand::List(list)), _) => return super::scan_history::list(list, invocation),
        (Some(ScanCommand::Diff(diff)), _) => return super::scan_history::diff(diff, invocation),
        (None, Some(path)) => path,
        (None, None) => {
            return Err(ErrorBody {
                code: "invalid_arguments".into(),
                family: ErrorFamily::Request,
                stage: ErrorStage::Arguments,
                message: "`svalnir scan` needs a PATH, `list`, or `diff`".to_owned(),
                fields: &["path"],
                operation_id: None,
                plan_id: None,
                next_action: NextAction::CorrectRequest,
            }
            .into());
        }
    };
    let root: PathBuf = invocation.environment.resolve(path, &["path"])?;
    let max_duration: Option<Nanoseconds> = arguments
        .max_duration
        .map(|limit| Nanoseconds::try_from(limit).unwrap_or(Nanoseconds::new(u64::MAX)));
    // A scan that the user starts measures on a small pool.
    let workers: u32 = arguments.workers.unwrap_or_else(user_scan_workers);
    let mut view: ScanView = scan_root(
        &root,
        arguments.save,
        max_duration,
        workers,
        invocation.environment,
    )?;
    view.file_review = FileReview::of(
        &view.scan,
        &arguments.review,
        wall_now(),
        account_home(invocation.environment).as_deref(),
    );
    invocation.warnings.append(&mut view.warnings);
    invocation.emit(Kind::Snapshot, &view, ScanView::render)?;
    Ok(view.status())
}

/// The sources of the capacity groups of `report`. A test build reads only
/// the fixture home directory: no application folder of the host, no asset
/// folder of the system, and no volume of the container.
fn group_sources(environment: &Environment) -> capacity::GroupSources {
    let mut sources = capacity::GroupSources::of_host(
        environment.home.clone(),
        environment.seams.full_disk_access(),
    );
    if cfg!(test) {
        sources
            .folders
            .retain(|folder| folder.folder == svalnir_core::app::AppFolder::User);
        sources.assets = PathBuf::from("/nonexistent-svalnir-assets");
        sources.volumes = false;
    }
    sources
}

pub(crate) fn report(
    arguments: &ReportArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let saved: Option<SavedScan> = arguments
        .scan
        .as_deref()
        .map(|scan| load_report(scan, invocation.environment))
        .transpose()?;
    let capacity: CapacityView = capacity::collect(
        &CapacityRequest {
            window: arguments.window,
            limit: arguments.limit,
            threshold: arguments.threshold,
            groups: Some(group_sources(invocation.environment)),
            snapshot_tools: invocation.environment.seams.snapshot_tools(),
        },
        saved.as_ref().map(|saved| &saved.scan),
        invocation
            .environment
            .catalog_path()
            .map_err(|error| error.message),
    );
    let (storage, storage_unavailable) = storage_part(
        saved.as_ref(),
        invocation.environment.catalog_path(),
        wall_now(),
    );
    let view = ReportView {
        storage,
        storage_unavailable,
        recorded_started_at: saved.as_ref().map(|saved| saved.recorded_started_at),
        recorded_finished_at: saved.as_ref().map(|saved| saved.recorded_finished_at),
        file_review: saved.as_ref().and_then(|saved| {
            FileReview::of(
                &saved.scan,
                &arguments.review,
                wall_now(),
                account_home(invocation.environment).as_deref(),
            )
        }),
        device_backups: arguments.device_backups.then(|| {
            account_home(invocation.environment).map_or(
                DeviceBackupReport::Unavailable {
                    cause: BackupUnavailable::NotReadable,
                    area: None,
                },
                |home| read_device_backups(&home, invocation.environment.seams.full_disk_access()),
            )
        }),
        scan: saved.map(|saved| saved.scan),
        capacity,
        trash: TrashView::collect(invocation.environment),
        note: AUTHORITY_NOTE,
    };
    invocation.emit(Kind::Report, &view, ReportView::render)?;
    // The query succeeded. The coverage of the saved scan is in the result.
    Ok(ExitStatus::Success)
}

#[cfg(test)]
mod tests {
    use super::{ReportView, SaveState, ScanView, render_result};
    use crate::output::ExitStatus;
    use crate::test_support::scan_result;

    #[test]
    fn the_text_of_a_complete_scan_has_the_totals_and_the_lists() {
        let result = scan_result(false);
        let text = render_result(&result);
        assert!(
            text.contains(
                "Storage categories (list version 1); an attribution, not a reclaim figure"
            ),
            "{text}"
        );
        assert!(text.contains("Build output"), "{text}");
        assert!(!text.contains("Container storage"), "{text}");
        assert!(
            text.contains("Personal files by kind; an attribution, not a reclaim figure"),
            "{text}"
        );
        assert!(text.contains("Installer images"), "{text}");
        assert!(
            text.contains("Recognized locations: 1 listed, 0 more not listed"),
            "{text}"
        );
        assert!(
            text.starts_with("Scan scan_test of /data/project\n"),
            "{text}"
        );
        assert!(text.contains("Completion      finished"), "{text}");
        assert!(text.contains("Coverage        complete"), "{text}");
        assert!(text.contains("Logical size    3.0 MiB"), "{text}");
        assert!(text.contains("Allocated size  4.0 MiB"), "{text}");
        assert!(
            text.contains("Private size    unavailable (not_reported)"),
            "{text}"
        );
        assert!(
            text.contains("Clone-shared    unavailable (not_reported)"),
            "{text}"
        );
        let mut measured = result.clone();
        measured.private_allocation.bytes = super::PrivateBytes::Available {
            bytes: svalnir_core::quantity::Bytes::new(2 * 1024 * 1024),
        };
        let measured_text = render_result(&measured);
        assert!(
            measured_text
                .contains("Private size    2.0 MiB lower figure, no shared block (0 files"),
            "{measured_text}"
        );
        assert!(text.contains("/data/project/big.bin"), "{text}");
        assert!(!text.contains("Regions that the totals"), "{text}");
        let view = ScanView {
            scan: result,
            observations: None,
            save: SaveState::NotRequested,
            save_detail: None,
            warnings: Vec::new(),
            retention_error: None,
            file_review: None,
            note: super::AUTHORITY_NOTE,
        };
        assert_eq!(view.status(), ExitStatus::Success);
        assert!(view.render().contains("The result is not saved."));
        assert!(view.render().contains("do not authorize a cleanup"));
    }

    #[test]
    fn a_partial_scan_names_its_regions_and_has_status_4() {
        let result = scan_result(true);
        let view = ScanView {
            scan: result,
            observations: None,
            save: SaveState::Saved,
            save_detail: None,
            warnings: Vec::new(),
            retention_error: None,
            file_review: None,
            note: super::AUTHORITY_NOTE,
        };
        let text = view.render();
        assert!(text.contains("Coverage        partial"), "{text}");
        assert!(
            text.contains("The totals are a sum of the measured part only."),
            "{text}"
        );
        assert!(
            text.contains("inaccessible  permission_denied  /data/project/secret"),
            "{text}"
        );
        // A control character in a file name does not reach the terminal.
        assert!(text.contains("/data/project/a\\u{1b}[31mb"), "{text}");
        assert!(!text.contains('\x1b'));
        assert!(text.contains("svalnir report --scan scan_test"), "{text}");
        assert_eq!(view.status(), ExitStatus::Partial);
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["scan"]["coverage"], "partial");
        assert_eq!(json["scan"]["totals"]["allocated_bytes"], "4194304");
        assert_eq!(json["scan"]["regions"][0]["cause"], "permission_denied");
        assert_eq!(json["scan"]["root"]["encoding"], "utf8");
        assert_eq!(json["save"], "saved");
        assert_eq!(json["observations"], serde_json::Value::Null);
    }

    #[test]
    fn a_requested_save_that_was_not_done_says_why() {
        let view = ScanView {
            scan: scan_result(false),
            observations: None,
            save: SaveState::NotSaved,
            save_detail: Some("the root is not a directory".to_owned()),
            warnings: Vec::new(),
            retention_error: None,
            file_review: None,
            note: super::AUTHORITY_NOTE,
        };
        assert!(
            view.render()
                .contains("`--save` was given and the result is not saved")
        );
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["save"], "not_saved");
        assert_eq!(json["save_detail"], "the root is not a directory");
    }

    #[test]
    fn a_failed_read_back_keeps_the_scan_result() {
        let view = ScanView {
            scan: scan_result(false),
            observations: None,
            save: SaveState::SavedReadbackFailed,
            save_detail: Some("io".to_owned()),
            warnings: Vec::new(),
            retention_error: None,
            file_review: None,
            note: super::AUTHORITY_NOTE,
        };
        assert!(view.render().contains("read-back of the record failed"));
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["save"], "saved_readback_failed");
        assert_eq!(json["scan"]["scan_id"], "scan_test");
    }

    #[test]
    fn a_state_directory_error_is_not_reported_as_no_saved_scan() {
        let (mut environment, directory) = crate::test_support::environment();
        // The state directory is a file, so the catalog path is under a file.
        let state = directory.path().join("state-file");
        std::fs::write(&state, b"x").unwrap();
        environment.state_directory_override = Some(state.into_os_string());
        let error = super::load_report("scan_test", &environment).unwrap_err();
        assert_eq!(&*error.code, "state_store_unavailable");
    }

    #[test]
    fn a_missing_catalog_is_no_saved_scan() {
        let (environment, _directory) = crate::test_support::environment();
        let error = super::load_report("scan_test", &environment).unwrap_err();
        assert_eq!(&*error.code, "scan_not_found");
    }

    #[test]
    fn a_report_says_that_the_record_is_from_the_past() {
        let result = scan_result(false);
        let finished = result.finished.wall.unwrap();
        let view = ReportView {
            scan: Some(result),
            recorded_started_at: Some(finished),
            recorded_finished_at: Some(finished),
            capacity: crate::commands::capacity::tests::view(),
            file_review: None,
            storage: None,
            storage_unavailable: None,
            device_backups: None,
            trash: crate::commands::trash::TrashView::of(None),
            note: super::AUTHORITY_NOTE,
        };
        let text = view.render();
        assert!(
            text.contains("This is a saved record from 2026-01-02T03:04:05Z."),
            "{text}"
        );
        assert!(
            text.contains("Capacity of the startup data volume"),
            "{text}"
        );
        assert!(
            text.contains("Trash  ")
                && text.contains("unavailable (the home directory is not known)"),
            "{text}"
        );
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["trash"]["unavailable"], "home_not_known");
        assert_eq!(json["recorded_finished_at"], "2026-01-02T03:04:05Z");
        assert_eq!(json["capacity"]["schema_version"], 6);
    }
}
