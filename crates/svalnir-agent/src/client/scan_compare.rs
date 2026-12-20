use std::collections::BTreeMap;

use serde::Serialize;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::{ByteDelta, Bytes, EntryCount};
use svalnir_core::storage::StorageCategory;
use svalnir_core::time::WallTime;

use super::storage::{SavedScan, SavedScanError, saved_scan};
use crate::scan::{CategoryBreakdown, RegionCause, ScanCompletion};
use crate::store::{DirectoryRow, QueryLimit, ScanQuery, Store, StoreError};

pub const MAX_SCAN_LIST_LIMIT: u32 = 100;

pub const DEFAULT_SCAN_LIST_LIMIT: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Figures {
    pub logical_bytes: Bytes,
    pub allocated_bytes: Bytes,
    pub entries: EntryCount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SignedFigures {
    pub logical_bytes: ByteDelta,
    pub allocated_bytes: ByteDelta,
    #[serde(serialize_with = "signed_text")]
    pub entries: i128,
}

fn signed_text<S: serde::Serializer>(value: &i128, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FigureChange {
    pub before: Figures,
    pub after: Figures,
    pub change: SignedFigures,
}

fn delta(after: Bytes, before: Bytes) -> ByteDelta {
    ByteDelta::new(i128::from(after.get()) - i128::from(before.get())).unwrap_or(ByteDelta::ZERO)
}

impl FigureChange {
    fn of(before: Figures, after: Figures) -> Self {
        Self {
            before,
            after,
            change: SignedFigures {
                logical_bytes: delta(after.logical_bytes, before.logical_bytes),
                allocated_bytes: delta(after.allocated_bytes, before.allocated_bytes),
                entries: i128::from(after.entries.get()) - i128::from(before.entries.get()),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SavedScanEntry {
    pub scan_id: ScanId,
    pub root: LosslessPath,
    pub started_at: WallTime,
    pub finished_at: WallTime,
    pub content: EntryContent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum EntryContent {
    Available {
        completion: ScanCompletion,
        coverage: Coverage,
        totals: Figures,
        region_causes: Vec<RegionCause>,
        regions_omitted: EntryCount,
    },
    Unavailable {
        cause: EntryUnavailable,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryUnavailable {
    UnreadableRecord,
}

fn totals_of(scan: &SavedScan) -> Figures {
    Figures {
        logical_bytes: scan.result.totals.logical_bytes,
        allocated_bytes: scan.result.totals.allocated_bytes,
        entries: scan.result.totals.entries,
    }
}

fn entry_of(scan: &SavedScan) -> SavedScanEntry {
    let mut region_causes: Vec<RegionCause> = Vec::new();
    for region in &scan.result.regions {
        if !region_causes.contains(&region.cause) {
            region_causes.push(region.cause);
        }
    }
    SavedScanEntry {
        scan_id: scan.scan_id.clone(),
        root: scan.root.clone(),
        started_at: scan.started_at,
        finished_at: scan.finished_at,
        content: EntryContent::Available {
            completion: scan.result.completion,
            coverage: scan.result.coverage.clone(),
            totals: totals_of(scan),
            region_causes,
            regions_omitted: scan.result.regions_omitted,
        },
    }
}

enum Loaded {
    Readable(Box<SavedScan>),
    Unreadable(SavedScanEntry),
    Missing,
}

fn load(store: &Store, scan_id: &ScanId) -> Result<Loaded, StoreError> {
    match saved_scan(store, scan_id) {
        Ok(Some(scan)) => Ok(Loaded::Readable(Box::new(scan))),
        Ok(None) => Ok(Loaded::Missing),
        Err(SavedScanError::Store(error)) => Err(error),
        Err(SavedScanError::Unreadable) => {
            let Some(record) = store.scan(scan_id)? else {
                return Ok(Loaded::Missing);
            };
            Ok(Loaded::Unreadable(SavedScanEntry {
                scan_id: record.scan_id,
                root: record.root,
                started_at: record.started_at,
                finished_at: record.finished_at,
                content: EntryContent::Unavailable {
                    cause: EntryUnavailable::UnreadableRecord,
                },
            }))
        }
    }
}

impl Loaded {
    fn entry(&self) -> Option<SavedScanEntry> {
        match self {
            Self::Readable(scan) => Some(entry_of(scan)),
            Self::Unreadable(entry) => Some(entry.clone()),
            Self::Missing => None,
        }
    }
}

pub fn saved_scan_list(
    store: &Store,
    limit: QueryLimit,
) -> Result<Vec<SavedScanEntry>, StoreError> {
    saved_scan_page(store, limit, None, 0)
}

pub fn saved_scan_page(
    store: &Store,
    limit: QueryLimit,
    root: Option<&LosslessPath>,
    offset: u32,
) -> Result<Vec<SavedScanEntry>, StoreError> {
    let mut entries: Vec<SavedScanEntry> = Vec::new();
    for summary in store.scan_page(&ScanQuery::newest(limit), root, offset)? {
        if let Some(entry) = load(store, &summary.scan_id)?.entry() {
            entries.push(entry);
        }
    }
    Ok(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Before,
    After,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotComparableReason {
    ScanNotFound,
    UnreadableRecord,
    DifferentRoots,
    DifferentRootIdentity,
    IncompleteCoverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoriesUnavailable {
    NoCategories,
    ListVersionDiffers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CategoryChange {
    pub category: StorageCategory,
    #[serde(flatten)]
    pub figures: FigureChange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum CategoryChanges {
    Available {
        list_version: u32,
        rows: Vec<CategoryChange>,
    },
    Unavailable {
        cause: CategoriesUnavailable,
        scans: Vec<Side>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildState {
    Changed,
    Added,
    Removed,
    NotInBeforeIndex,
    NotInAfterIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChildFigures {
    #[serde(flatten)]
    pub figures: Figures,
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChildChange {
    pub name: LosslessPath,
    pub state: ChildState,
    pub before: Option<ChildFigures>,
    pub after: Option<ChildFigures>,
    pub change: Option<SignedFigures>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildrenUnavailable {
    NoIndex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum ChildChanges {
    Available {
        root_files: FigureChange,
        rows: Vec<ChildChange>,
    },
    Unavailable {
        cause: ChildrenUnavailable,
        scans: Vec<Side>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "comparison", rename_all = "snake_case")]
pub enum ComparisonOutcome {
    Comparable {
        totals: Box<FigureChange>,
        categories: CategoryChanges,
        children: Box<ChildChanges>,
    },
    NotComparable {
        reason: NotComparableReason,
        scans: Vec<Side>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanComparison {
    pub before: Option<SavedScanEntry>,
    pub after: Option<SavedScanEntry>,
    pub outcome: ComparisonOutcome,
}

fn sides(before: bool, after: bool) -> Vec<Side> {
    [(before, Side::Before), (after, Side::After)]
        .into_iter()
        .filter_map(|(has, side)| has.then_some(side))
        .collect()
}

pub fn compare_saved_scans(
    store: &Store,
    before: &ScanId,
    after: &ScanId,
) -> Result<ScanComparison, StoreError> {
    let first: Loaded = load(store, before)?;
    let second: Loaded = load(store, after)?;
    let (before_entry, after_entry) = (first.entry(), second.entry());
    let not_comparable = |reason: NotComparableReason, scans: Vec<Side>| ScanComparison {
        before: before_entry.clone(),
        after: after_entry.clone(),
        outcome: ComparisonOutcome::NotComparable { reason, scans },
    };
    let missing: Vec<Side> = sides(
        matches!(first, Loaded::Missing),
        matches!(second, Loaded::Missing),
    );
    if !missing.is_empty() {
        return Ok(not_comparable(NotComparableReason::ScanNotFound, missing));
    }
    let (Loaded::Readable(first), Loaded::Readable(second)) = (&first, &second) else {
        return Ok(not_comparable(
            NotComparableReason::UnreadableRecord,
            sides(
                matches!(first, Loaded::Unreadable(_)),
                matches!(second, Loaded::Unreadable(_)),
            ),
        ));
    };
    if first.root.as_bytes() != second.root.as_bytes() {
        return Ok(not_comparable(
            NotComparableReason::DifferentRoots,
            Vec::new(),
        ));
    }
    if first.result.volume.root_object != second.result.volume.root_object
        || first
            .result
            .volume
            .identity
            .as_ref()
            .map(|volume| &volume.volume_id)
            != second
                .result
                .volume
                .identity
                .as_ref()
                .map(|volume| &volume.volume_id)
    {
        return Ok(not_comparable(
            NotComparableReason::DifferentRootIdentity,
            Vec::new(),
        ));
    }
    let incomplete = sides(
        first.result.coverage != Coverage::Complete
            || first.result.completion != ScanCompletion::Finished,
        second.result.coverage != Coverage::Complete
            || second.result.completion != ScanCompletion::Finished,
    );
    if !incomplete.is_empty() {
        return Ok(not_comparable(
            NotComparableReason::IncompleteCoverage,
            incomplete,
        ));
    }
    Ok(ScanComparison {
        before: before_entry.clone(),
        after: after_entry.clone(),
        outcome: ComparisonOutcome::Comparable {
            totals: Box::new(FigureChange::of(totals_of(first), totals_of(second))),
            categories: category_changes(&first.result.categories, &second.result.categories),
            children: Box::new(child_changes(store, &first.scan_id, &second.scan_id)?),
        },
    })
}

fn category_changes(before: &CategoryBreakdown, after: &CategoryBreakdown) -> CategoryChanges {
    let (
        CategoryBreakdown::Available {
            list_version: before_version,
            totals: before_totals,
            ..
        },
        CategoryBreakdown::Available {
            list_version: after_version,
            totals: after_totals,
            ..
        },
    ) = (before, after)
    else {
        return CategoryChanges::Unavailable {
            cause: CategoriesUnavailable::NoCategories,
            scans: sides(
                matches!(before, CategoryBreakdown::Unavailable { .. }),
                matches!(after, CategoryBreakdown::Unavailable { .. }),
            ),
        };
    };
    if before_version != after_version {
        return CategoryChanges::Unavailable {
            cause: CategoriesUnavailable::ListVersionDiffers,
            scans: Vec::new(),
        };
    }
    let figures = |category: StorageCategory, totals: &[crate::scan::CategoryTotal]| {
        totals
            .iter()
            .find(|total| total.category == category)
            .map_or(
                Figures {
                    logical_bytes: Bytes::ZERO,
                    allocated_bytes: Bytes::ZERO,
                    entries: EntryCount::ZERO,
                },
                |total| Figures {
                    logical_bytes: total.logical_bytes,
                    allocated_bytes: total.allocated_bytes,
                    entries: total.entries,
                },
            )
    };
    CategoryChanges::Available {
        list_version: *after_version,
        rows: after_totals
            .iter()
            .map(|total| CategoryChange {
                category: total.category,
                figures: FigureChange::of(
                    figures(total.category, before_totals),
                    figures(total.category, after_totals),
                ),
            })
            .collect(),
    }
}

struct RootChildren {
    root: DirectoryRow,
    children: BTreeMap<Vec<u8>, DirectoryRow>,
    complete: bool,
}

fn root_children(store: &Store, scan_id: &ScanId) -> Result<Option<RootChildren>, StoreError> {
    let Some(root) = store.scan_directory(scan_id, 0)? else {
        return Ok(None);
    };
    let rows: Vec<DirectoryRow> =
        store.scan_directory_children(scan_id, 0, QueryLimit::new(QueryLimit::MAX)?)?;
    let complete: bool = !root.partial
        && u64::try_from(rows.len()).is_ok_and(|read| read == root.subdirectories.get());
    Ok(Some(RootChildren {
        children: rows
            .into_iter()
            .map(|row| (row.name.clone(), row))
            .collect(),
        root,
        complete,
    }))
}

fn row_figures(row: &DirectoryRow) -> ChildFigures {
    ChildFigures {
        figures: Figures {
            logical_bytes: row.logical_bytes,
            allocated_bytes: row.allocated_bytes,
            entries: row.entries,
        },
        partial: row.partial,
    }
}

fn root_file_figures(row: &DirectoryRow) -> Figures {
    Figures {
        logical_bytes: row.file_logical_bytes,
        allocated_bytes: row.file_allocated_bytes,
        entries: row.files,
    }
}

const fn zero_figures() -> Figures {
    Figures {
        logical_bytes: Bytes::ZERO,
        allocated_bytes: Bytes::ZERO,
        entries: EntryCount::ZERO,
    }
}

fn child_changes(
    store: &Store,
    before: &ScanId,
    after: &ScanId,
) -> Result<ChildChanges, StoreError> {
    let (Some(first), Some(second)) = (root_children(store, before)?, root_children(store, after)?)
    else {
        return Ok(ChildChanges::Unavailable {
            cause: ChildrenUnavailable::NoIndex,
            scans: sides(
                store.scan_directory(before, 0)?.is_none(),
                store.scan_directory(after, 0)?.is_none(),
            ),
        });
    };
    let mut names: Vec<&Vec<u8>> = first
        .children
        .keys()
        .chain(second.children.keys())
        .collect();
    names.sort();
    names.dedup();
    let mut rows: Vec<ChildChange> = names
        .into_iter()
        .filter_map(|name| {
            let old: Option<ChildFigures> = first.children.get(name).map(row_figures);
            let new: Option<ChildFigures> = second.children.get(name).map(row_figures);
            let state: ChildState = match (old, new) {
                (Some(_), Some(_)) => ChildState::Changed,
                (None, _) if first.complete => ChildState::Added,
                (None, _) => ChildState::NotInBeforeIndex,
                (_, None) if second.complete => ChildState::Removed,
                (_, None) => ChildState::NotInAfterIndex,
            };
            let change: Option<SignedFigures> = match state {
                ChildState::NotInBeforeIndex | ChildState::NotInAfterIndex => None,
                _ => Some(
                    FigureChange::of(
                        old.map_or(zero_figures(), |figures| figures.figures),
                        new.map_or(zero_figures(), |figures| figures.figures),
                    )
                    .change,
                ),
            };
            Some(ChildChange {
                name: LosslessPath::from_bytes(name.clone()).ok()?,
                state,
                before: old,
                after: new,
                change,
            })
        })
        .collect();
    rows.sort_by_key(|row| {
        std::cmp::Reverse(
            row.change
                .map_or(0, |change| change.allocated_bytes.get().unsigned_abs()),
        )
    });
    Ok(ChildChanges::Available {
        root_files: FigureChange::of(
            root_file_figures(&first.root),
            root_file_figures(&second.root),
        ),
        rows,
    })
}

#[cfg(test)]
#[path = "scan_compare_tests.rs"]
mod tests;
