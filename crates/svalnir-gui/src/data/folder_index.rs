//! The directory index of a scan in the window (`docs/RESOURCE_MODEL.md`
//! section 8, "Directory index"; backlog task `SCAN-07`).
//!
//! The index lets the Storage screen open a folder below the scan root with
//! no new scan. A folder that is not in the index has no record: the screen
//! says so and scans it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use svalnir_core::storage::StorageCategory;

use super::model::{CategoryState, ChildGroup, ChildSize, ScanSummary};

/// One directory of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRow {
    /// The position of the parent; `None` for the root.
    pub parent: Option<u32>,
    /// The name in the parent, with each byte; empty for the root.
    pub name: Vec<u8>,
    /// The logical total of the subtree.
    pub logical: u64,
    /// The allocated total of the subtree.
    pub allocated: u64,
    /// The names below the folder.
    pub entries: u64,
    /// The logical bytes of the direct names that are not folders.
    pub file_logical: u64,
    /// The allocated bytes of the direct names that are not folders.
    pub file_allocated: u64,
    /// The number of direct names that are not folders.
    pub files: u64,
    /// The number of direct names that are folders.
    pub subdirectories: u64,
    /// The modification time of the folder object.
    pub modified: Option<SystemTime>,
    /// The storage category of the folder object.
    pub category: Option<StorageCategory>,
    /// Whether a region below the folder is missing.
    pub partial: bool,
}

/// The directory index of one scan, with the children of each row.
#[derive(Debug, PartialEq, Eq)]
pub struct FolderIndex {
    /// The root of the scan.
    pub root: PathBuf,
    /// The rows, the root first, each after its parent.
    pub rows: Vec<FolderRow>,
    /// The positions of the children of each row.
    children: Vec<Vec<u32>>,
    /// The bound of the index.
    pub limit: usize,
    /// The number of measured folders that are not in the index.
    pub omitted: u64,
}

/// Where a folder is, relative to an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexLookup {
    /// The folder is the row at this position.
    Found(u32),
    /// The folder is below the root of the index, and the index has no row
    /// for it: it is outside the bound, or the scan did not open it.
    NotIndexed,
    /// The folder is not below the root of the index.
    Outside,
}

impl FolderIndex {
    /// An index of `rows` for the scan of `root`. A row whose parent is not
    /// a row before it is dropped with the rows below it.
    #[must_use]
    pub fn new(root: PathBuf, rows: Vec<FolderRow>, limit: usize, omitted: u64) -> Self {
        let mut kept: Vec<FolderRow> = Vec::with_capacity(rows.len());
        let mut positions: Vec<Option<u32>> = Vec::with_capacity(rows.len());
        let mut children: Vec<Vec<u32>> = Vec::with_capacity(rows.len());
        for (index, mut row) in rows.into_iter().enumerate() {
            let parent: Option<Option<u32>> = match row.parent {
                None if index == 0 => Some(None),
                None => None,
                Some(parent) => usize::try_from(parent)
                    .ok()
                    .filter(|parent| *parent < index)
                    .and_then(|parent| positions[parent])
                    .map(Some),
            };
            let position: Option<u32> = parent.and_then(|parent| {
                let position: u32 = u32::try_from(kept.len()).ok()?;
                row.parent = parent;
                if let Some(parent) = parent {
                    children[usize::try_from(parent).ok()?].push(position);
                }
                kept.push(row);
                children.push(Vec::new());
                Some(position)
            });
            positions.push(position);
        }
        Self {
            root,
            rows: kept,
            children,
            limit,
            omitted,
        }
    }

    /// The position of `path` in the index.
    #[must_use]
    pub fn lookup(&self, path: &Path) -> IndexLookup {
        let Ok(relative) = path.strip_prefix(&self.root) else {
            return IndexLookup::Outside;
        };
        if self.rows.is_empty() {
            return IndexLookup::NotIndexed;
        }
        let mut position: u32 = 0;
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return IndexLookup::NotIndexed;
            };
            let found: Option<u32> = self
                .children
                .get(usize::try_from(position).unwrap_or(usize::MAX))
                .and_then(|children| {
                    children.iter().copied().find(|child| {
                        self.row(*child)
                            .is_some_and(|row| row.name.as_slice() == name.as_bytes())
                    })
                });
            match found {
                Some(child) => position = child,
                None => return IndexLookup::NotIndexed,
            }
        }
        IndexLookup::Found(position)
    }

    /// The row at `position`.
    #[must_use]
    pub fn row(&self, position: u32) -> Option<&FolderRow> {
        self.rows.get(usize::try_from(position).ok()?)
    }

    /// The path of the row at `position`.
    #[must_use]
    pub fn path_of(&self, position: u32) -> Option<PathBuf> {
        let mut names: Vec<&[u8]> = Vec::new();
        let mut current: u32 = position;
        loop {
            let row: &FolderRow = self.row(current)?;
            match row.parent {
                Some(parent) => {
                    names.push(&row.name);
                    current = parent;
                }
                None => break,
            }
        }
        let mut path: PathBuf = self.root.clone();
        for name in names.into_iter().rev() {
            path.push(OsStr::from_bytes(name));
        }
        Some(path)
    }

    /// The children of the folder at `position` as rows of the Storage
    /// screen: each indexed folder, one row for the direct files, and one
    /// row for the folders that the index has no record of.
    #[must_use]
    pub fn children_of(&self, position: u32) -> Vec<ChildSize> {
        let (Some(row), Some(folder)) = (self.row(position), self.path_of(position)) else {
            return Vec::new();
        };
        let positions: &[u32] = self
            .children
            .get(usize::try_from(position).unwrap_or(usize::MAX))
            .map_or(&[], Vec::as_slice);
        let mut children: Vec<ChildSize> = Vec::with_capacity(positions.len() + 2);
        let mut indexed_logical: u64 = 0;
        let mut indexed_allocated: u64 = 0;
        for child in positions {
            let Some(child_row) = self.row(*child) else {
                continue;
            };
            indexed_logical = indexed_logical.saturating_add(child_row.logical);
            indexed_allocated = indexed_allocated.saturating_add(child_row.allocated);
            let name: &OsStr = OsStr::from_bytes(&child_row.name);
            children.push(ChildSize {
                name: name.to_string_lossy().into_owned(),
                path: folder.join(name),
                is_directory: true,
                logical: child_row.logical,
                allocated: child_row.allocated,
                entries: Some(child_row.entries),
                modified: child_row.modified,
                category: child_row.category,
                group: None,
            });
        }
        if row.files > 0 {
            children.push(ChildSize {
                name: format!("Files in this folder ({})", row.files),
                path: folder.clone(),
                is_directory: false,
                logical: row.file_logical,
                allocated: row.file_allocated,
                entries: Some(row.files),
                modified: None,
                category: None,
                group: Some(ChildGroup::DirectFiles),
            });
        }
        let missing: u64 = row
            .subdirectories
            .saturating_sub(u64::try_from(positions.len()).unwrap_or(u64::MAX));
        if missing > 0 {
            // The folders with no record, and the folder object itself.
            children.push(ChildSize {
                name: format!("Folders not in the index ({missing})"),
                path: folder,
                is_directory: false,
                logical: row
                    .logical
                    .saturating_sub(row.file_logical)
                    .saturating_sub(indexed_logical),
                allocated: row
                    .allocated
                    .saturating_sub(row.file_allocated)
                    .saturating_sub(indexed_allocated),
                entries: None,
                modified: None,
                category: None,
                group: Some(ChildGroup::NotIndexed),
            });
        }
        children
    }

    /// The summary of the folder at `position` from the index, with no new
    /// scan. `base` is the summary of the scan of the root of the index: the
    /// folder keeps its time, its record, and the items of its lists of the
    /// largest items below the folder. `None` for a position with no row.
    #[must_use]
    pub fn summary_of(self: &Arc<Self>, position: u32, base: &ScanSummary) -> Option<ScanSummary> {
        let row: &FolderRow = self.row(position)?;
        let folder: PathBuf = self.path_of(position)?;
        let below = |path: &Path| path.starts_with(&folder) && path != folder;
        Some(ScanSummary {
            root_identity: None,
            root: folder.clone(),
            children: self.children_of(position),
            total_logical: row.logical,
            total_allocated: row.allocated,
            entries_examined: row.entries,
            complete: !row.partial,
            ended: base.ended,
            gaps: Vec::new(),
            // The time of the scan of the index, so that an operation during
            // that scan counts as in the root (`STOR-14`).
            elapsed: base.elapsed,
            finished_at: base.finished_at,
            categories: CategoryState::Unavailable(
                "The index of the scan has no category totals of a folder. Scan the folder for them."
                    .to_owned(),
            ),
            largest_files: base
                .largest_files
                .iter()
                .filter(|item| below(&item.path))
                .cloned()
                .collect(),
            kinds: None,
            largest_directories: base
                .largest_directories
                .iter()
                .filter(|item| below(&item.path))
                .cloned()
                .collect(),
            scan_id: base.scan_id.clone(),
            save_problem: None,
            saved: base.saved,
            index: Some(Arc::clone(self)),
            index_position: Some(position),
            stale: std::collections::BTreeSet::new(),
            remeasured: std::collections::BTreeSet::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::SystemTime;

    use super::{FolderIndex, FolderRow, IndexLookup};
    use crate::data::model::{CategoryState, ChildGroup, ScanEnd, ScanSummary};

    fn row(parent: Option<u32>, name: &str, allocated: u64) -> FolderRow {
        FolderRow {
            parent,
            name: name.as_bytes().to_vec(),
            logical: allocated / 2,
            allocated,
            entries: 4,
            file_logical: 10,
            file_allocated: 4_096,
            files: u64::from(name.is_empty()),
            subdirectories: 3 * u64::from(name.is_empty()),
            modified: None,
            category: None,
            partial: false,
        }
    }

    fn index() -> Arc<FolderIndex> {
        Arc::new(FolderIndex::new(
            PathBuf::from("/r"),
            vec![
                row(None, "", 100_000),
                row(Some(0), "a", 60_000),
                row(Some(0), "b", 20_000),
                row(Some(1), "deep", 50_000),
                // A row whose parent is not before it is dropped.
                row(Some(9), "lost", 1),
            ],
            4,
            2,
        ))
    }

    #[test]
    fn a_path_is_found_by_its_names() {
        let index = index();
        assert_eq!(index.rows.len(), 4);
        assert_eq!(index.lookup(Path::new("/r")), IndexLookup::Found(0));
        assert_eq!(index.lookup(Path::new("/r/a/deep")), IndexLookup::Found(3));
        assert_eq!(index.lookup(Path::new("/r/c")), IndexLookup::NotIndexed);
        assert_eq!(index.lookup(Path::new("/other")), IndexLookup::Outside);
        assert_eq!(index.path_of(3), Some(PathBuf::from("/r/a/deep")));
    }

    #[test]
    fn the_children_have_the_direct_files_and_the_folders_with_no_record() {
        let children = index().children_of(0);
        let names: Vec<&str> = children.iter().map(|child| child.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "a",
                "b",
                "Files in this folder (1)",
                "Folders not in the index (1)"
            ]
        );
        assert_eq!(children[2].group, Some(ChildGroup::DirectFiles));
        assert_eq!(children[2].allocated, 4_096);
        // 100,000 - 4,096 - 60,000 - 20,000.
        assert_eq!(children[3].allocated, 15_904);
        assert_eq!(children[3].group, Some(ChildGroup::NotIndexed));
    }

    #[test]
    fn a_folder_summary_comes_from_the_index_with_no_scan() {
        let index = index();
        let base = ScanSummary {
            root_identity: None,
            root: PathBuf::from("/r"),
            children: Vec::new(),
            total_logical: 50_000,
            total_allocated: 100_000,
            entries_examined: 4,
            complete: true,
            ended: ScanEnd::Finished,
            gaps: Vec::new(),
            elapsed: None,
            finished_at: SystemTime::UNIX_EPOCH,
            categories: CategoryState::Unavailable(String::new()),
            largest_files: Vec::new(),
            kinds: None,
            largest_directories: Vec::new(),
            scan_id: Some("scan_x".to_owned()),
            save_problem: None,
            saved: false,
            index: Some(Arc::clone(&index)),
            index_position: Some(0),
            stale: std::collections::BTreeSet::new(),
            remeasured: std::collections::BTreeSet::new(),
        };
        let folder = index.summary_of(1, &base).unwrap();
        assert_eq!(folder.root, PathBuf::from("/r/a"));
        assert_eq!(folder.total_allocated, 60_000);
        assert_eq!(folder.children.len(), 1);
        assert_eq!(folder.children[0].path, PathBuf::from("/r/a/deep"));
        assert_eq!(folder.index_position, Some(1));
        assert_eq!(folder.scan_id.as_deref(), Some("scan_x"));
    }
}
