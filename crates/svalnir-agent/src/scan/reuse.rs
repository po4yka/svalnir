use std::collections::{BTreeSet, HashMap, HashSet};

use svalnir_core::digest::ContentDigest;
use svalnir_core::file::InodeNumber;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::EntryCount;
use svalnir_core::storage::{ClassifierContext, ItemLabel};

use super::index::IndexCandidate;
use super::model::{
    CategoryTotal, FullScanReason, IndexBase, IndexedDirectory, KindSum, ScanCompletion, ScanPhase,
    ScanRequest, ScanResult, ScanTimestamp, ScanTotals, ScanVolumeEvidence, SharedStorageEvidence,
    SubtreeSums,
};

pub(super) fn trimmed(path: &[u8]) -> &[u8] {
    let mut end: usize = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

fn joined(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path: Vec<u8> = parent.to_vec();
    if path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

fn below_prefix(directory: &[u8]) -> Vec<u8> {
    let directory: &[u8] = trimmed(directory);
    if directory.last() == Some(&b'/') {
        directory.to_vec()
    } else {
        joined(directory, b"")
    }
}

pub(super) fn classifier_digest(context: Option<&ClassifierContext>) -> Option<String> {
    context.map(|context| {
        ContentDigest::of_bytes(format!("{context:?}").as_bytes())
            .as_str()
            .to_owned()
    })
}

pub fn check_base(result: &ScanResult) -> Result<u64, FullScanReason> {
    if result.completion != ScanCompletion::Finished
        || result.coverage != Coverage::Complete
        || result.phase != ScanPhase::Final
        || !result.regions.is_empty()
        || result.regions_omitted != EntryCount::ZERO
    {
        return Err(FullScanReason::BaseNotComplete);
    }
    result
        .change_basis
        .as_ref()
        .map(|basis| basis.event_id)
        .ok_or(FullScanReason::NoEventStart)
}

fn minus(now: EntryCount, start: EntryCount) -> Option<EntryCount> {
    now.get().checked_sub(start.get()).map(EntryCount::new)
}

fn shared_minus(
    now: &SharedStorageEvidence,
    start: &SharedStorageEvidence,
) -> Option<SharedStorageEvidence> {
    Some(SharedStorageEvidence {
        hard_linked_objects: minus(now.hard_linked_objects, start.hard_linked_objects)?,
        hard_link_names_not_counted_again: minus(
            now.hard_link_names_not_counted_again,
            start.hard_link_names_not_counted_again,
        )?,
        hard_link_names_not_tracked: minus(
            now.hard_link_names_not_tracked,
            start.hard_link_names_not_tracked,
        )?,
        compressed_files: minus(now.compressed_files, start.compressed_files)?,
        files_allocated_below_logical: minus(
            now.files_allocated_below_logical,
            start.files_allocated_below_logical,
        )?,
    })
}

pub(super) fn shared_plus(
    sum: &SharedStorageEvidence,
    addition: &SharedStorageEvidence,
) -> SharedStorageEvidence {
    let plus = |left: EntryCount, right: EntryCount| {
        EntryCount::new(left.get().saturating_add(right.get()))
    };
    SharedStorageEvidence {
        hard_linked_objects: plus(sum.hard_linked_objects, addition.hard_linked_objects),
        hard_link_names_not_counted_again: plus(
            sum.hard_link_names_not_counted_again,
            addition.hard_link_names_not_counted_again,
        ),
        hard_link_names_not_tracked: plus(
            sum.hard_link_names_not_tracked,
            addition.hard_link_names_not_tracked,
        ),
        compressed_files: plus(sum.compressed_files, addition.compressed_files),
        files_allocated_below_logical: plus(
            sum.files_allocated_below_logical,
            addition.files_allocated_below_logical,
        ),
    }
}

pub(super) fn raw_since(now: &SubtreeSums, start: &SubtreeSums) -> Option<SubtreeSums> {
    let categories: Vec<CategoryTotal> = now
        .categories
        .iter()
        .zip(&start.categories)
        .map(|(now, start)| {
            Some(CategoryTotal {
                category: now.category,
                logical_bytes: now.logical_bytes.checked_sub(start.logical_bytes)?,
                allocated_bytes: now.allocated_bytes.checked_sub(start.allocated_bytes)?,
                entries: minus(now.entries, start.entries)?,
            })
        })
        .collect::<Option<Vec<CategoryTotal>>>()?;
    let kinds: Vec<KindSum> = now
        .kinds
        .iter()
        .zip(&start.kinds)
        .map(|(now, start)| {
            Some(KindSum {
                kind: now.kind,
                logical_bytes: now.logical_bytes.checked_sub(start.logical_bytes)?,
                allocated_bytes: now.allocated_bytes.checked_sub(start.allocated_bytes)?,
                files: minus(now.files, start.files)?,
            })
        })
        .collect::<Option<Vec<KindSum>>>()?;
    Some(SubtreeSums {
        totals: ScanTotals {
            files: minus(now.totals.files, start.totals.files)?,
            directories: minus(now.totals.directories, start.totals.directories)?,
            symlinks: minus(now.totals.symlinks, start.totals.symlinks)?,
            other_entries: minus(now.totals.other_entries, start.totals.other_entries)?,
            ..ScanTotals::default()
        },
        shared: shared_minus(&now.shared, &start.shared)?,
        recognized: minus(now.recognized, start.recognized)?,
        boundaries: minus(now.boundaries, start.boundaries)?,
        categories,
        kinds,
    })
}

pub(super) fn finished(mut raw: SubtreeSums, below: ScanTotals) -> SubtreeSums {
    raw.categories
        .retain(|total| total.entries != EntryCount::ZERO || total.allocated_bytes.get() != 0);
    raw.kinds.retain(|sum| sum.files != EntryCount::ZERO);
    raw.totals = ScanTotals {
        files: raw.totals.files,
        directories: raw.totals.directories,
        symlinks: raw.totals.symlinks,
        other_entries: raw.totals.other_entries,
        ..below
    };
    raw
}

pub(super) fn sums_since(
    now: &SubtreeSums,
    start: &SubtreeSums,
    below: ScanTotals,
) -> Option<SubtreeSums> {
    raw_since(now, start).map(|raw| finished(raw, below))
}

#[derive(Debug, Clone)]
pub(super) struct PlanRow {
    pub(super) path: Vec<u8>,
    pub(super) depth: u32,
    pub(super) row: IndexedDirectory,
    children: Vec<usize>,
}

impl PlanRow {
    pub(super) fn candidate(&self) -> IndexCandidate {
        IndexCandidate {
            path: self.path.clone(),
            depth: self.depth,
            logical_bytes: self.row.logical_bytes,
            allocated_bytes: self.row.allocated_bytes,
            entries: self.row.entries,
            file_logical_bytes: self.row.file_logical_bytes,
            file_allocated_bytes: self.row.file_allocated_bytes,
            files: self.row.files,
            subdirectories: self.row.subdirectories,
            modified: self.row.modified,
            category: self.row.category,
            partial: self.row.partial,
            inode: self.row.inode,
            sums: self.row.sums.clone(),
        }
    }
}

#[derive(Debug)]
pub(super) struct ReusePlan {
    pub(super) base: ScanId,
    pub(super) base_finished: ScanTimestamp,
    pub(super) lists: ScanResult,
    rows: Vec<PlanRow>,
    by_path: HashMap<Vec<u8>, usize>,
    root: Vec<u8>,
    changed: BTreeSet<Vec<u8>>,
    levels: usize,
    pub(super) reused: HashSet<Vec<u8>>,
}

fn same_volume(
    base: &ScanVolumeEvidence,
    request: &ScanRequest,
    volume: &ScanVolumeEvidence,
) -> bool {
    let base_uuid: Option<&String> = base
        .identity
        .as_ref()
        .and_then(|identity| identity.volume_uuid.as_ref());
    let uuid: Option<&String> = request
        .volume
        .as_ref()
        .and_then(|identity| identity.volume_uuid.as_ref());
    base_uuid.is_some()
        && base_uuid == uuid
        && base.device == volume.device
        && base.root_object == volume.root_object
}

impl ReusePlan {
    pub(super) fn new(
        base: IndexBase,
        request: &ScanRequest,
        volume: &ScanVolumeEvidence,
        levels: usize,
    ) -> Result<Self, FullScanReason> {
        let IndexBase {
            result: mut lists,
            changed,
        } = base;
        check_base(&lists)?;
        let root: Vec<u8> = trimmed(request.root.as_bytes()).to_vec();
        if trimmed(lists.root.as_bytes()) != root.as_slice() {
            return Err(FullScanReason::NoBase);
        }
        if lists.limits != request.limits {
            return Err(FullScanReason::OtherLimits);
        }
        if !same_volume(&lists.volume, request, volume) {
            return Err(FullScanReason::OtherVolume);
        }
        let digest: Option<String> = classifier_digest(request.categories.as_ref());
        if lists
            .change_basis
            .as_ref()
            .is_none_or(|basis| basis.classifier != digest)
        {
            return Err(FullScanReason::OtherClassifier);
        }
        let index: Vec<IndexedDirectory> = std::mem::take(&mut lists.index);
        if !index.iter().any(|row| row.sums.is_some()) {
            return Err(FullScanReason::NoIndex);
        }
        let mut rows: Vec<PlanRow> = Vec::with_capacity(index.len());
        for row in index {
            let placed: Option<(Vec<u8>, u32)> = match row.parent {
                None if rows.is_empty() => Some((root.clone(), 0)),
                None => None,
                Some(parent) => usize::try_from(parent)
                    .ok()
                    .and_then(|parent| rows.get(parent))
                    .map(|parent| {
                        (
                            joined(&parent.path, &row.name),
                            parent.depth.saturating_add(1),
                        )
                    }),
            };
            let Some((path, depth)) = placed else {
                return Err(FullScanReason::NoIndex);
            };
            let position: usize = rows.len();
            if let Some(parent) = row
                .parent
                .and_then(|parent| usize::try_from(parent).ok())
                .and_then(|parent| rows.get_mut(parent))
            {
                parent.children.push(position);
            }
            rows.push(PlanRow {
                path,
                depth,
                row,
                children: Vec::new(),
            });
        }
        let by_path: HashMap<Vec<u8>, usize> = rows
            .iter()
            .enumerate()
            .map(|(position, row)| (row.path.clone(), position))
            .collect();
        Ok(Self {
            base: lists.scan_id.clone(),
            base_finished: lists.finished,
            lists,
            rows,
            by_path,
            root,
            changed: changed.iter().map(|path| trimmed(path).to_vec()).collect(),
            levels,
            reused: HashSet::new(),
        })
    }

    fn changed_at_or_below(&self, directory: &[u8]) -> bool {
        let directory: &[u8] = trimmed(directory);
        if self.changed.contains(directory) {
            return true;
        }
        let prefix: Vec<u8> = below_prefix(directory);
        self.changed
            .range(prefix.clone()..)
            .next()
            .is_some_and(|path| path.starts_with(&prefix))
    }

    fn relative_names<'a>(&self, path: &'a [u8]) -> Vec<&'a [u8]> {
        path.get(self.root.len()..)
            .unwrap_or_default()
            .split(|byte| *byte == b'/')
            .filter(|name| !name.is_empty())
            .collect()
    }

    fn anchor(&self, path: &[u8]) -> Vec<u8> {
        let names: Vec<&[u8]> = self.relative_names(path);
        let kept: usize = names.len().saturating_sub(self.levels);
        names
            .iter()
            .take(kept)
            .fold(self.root.clone(), |path, name| joined(&path, name))
    }

    pub(super) fn candidate(&self, path: &[u8], inode: InodeNumber) -> Option<usize> {
        let path: &[u8] = trimmed(path);
        let position: usize = *self.by_path.get(path)?;
        let entry: &PlanRow = self.rows.get(position)?;
        let names: Vec<&[u8]> = self.relative_names(path);
        let below_bundle: bool = names.iter().rev().skip(1).any(|name| {
            ItemLabel::is_application_name(name) || ItemLabel::of_directory(name).is_some()
        });
        let usable: bool = entry.depth > 0
            && !entry.row.partial
            && entry.row.sums.is_some()
            && entry.row.inode == Some(inode)
            && !below_bundle
            && !self.changed_at_or_below(path)
            && (self.levels == 0 || !self.changed_at_or_below(&self.anchor(path)));
        usable.then_some(position)
    }

    pub(super) fn row(&self, position: usize) -> Option<&PlanRow> {
        self.rows.get(position)
    }

    pub(super) fn descendants(&self, position: usize) -> Vec<IndexCandidate> {
        let mut found: Vec<IndexCandidate> = Vec::new();
        let mut pending: Vec<usize> = self
            .rows
            .get(position)
            .map_or_default(|row| row.children.clone());
        while let Some(next) = pending.pop() {
            if let Some(row) = self.rows.get(next) {
                found.push(row.candidate());
                pending.extend_from_slice(&row.children);
            }
        }
        found
    }

    pub(super) fn below_reused(&self, path: &[u8]) -> bool {
        let path: &[u8] = trimmed(path);
        path.iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'/')
            .any(|(position, _)| self.reused.contains(&path[..position]))
    }
}
