//! The bounded directory index of a scan (`docs/RESOURCE_MODEL.md`
//! section 8, "Directory index").
//!
//! The builder keeps the largest directories in a heap of at most `limit`
//! candidates. The order puts a directory before each directory below it,
//! so the kept set is a tree from the root.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};

use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::StorageCategory;
use svalnir_core::time::WallTime;

use svalnir_core::file::InodeNumber;

use super::model::{DirectoryIndexSummary, IndexedDirectory, SubtreeSums};

/// The path bytes with no `/` at the end, except for the path `/`: a scan
/// root can be given with a `/` at the end.
fn trimmed(path: &[u8]) -> &[u8] {
    let mut end: usize = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

/// One measured directory, before the selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IndexCandidate {
    /// The full path, with each byte.
    pub(super) path: Vec<u8>,
    /// The depth from the root; the root is 0.
    pub(super) depth: u32,
    pub(super) logical_bytes: Bytes,
    pub(super) allocated_bytes: Bytes,
    pub(super) entries: EntryCount,
    pub(super) file_logical_bytes: Bytes,
    pub(super) file_allocated_bytes: Bytes,
    pub(super) files: EntryCount,
    pub(super) subdirectories: EntryCount,
    pub(super) modified: Option<WallTime>,
    pub(super) category: Option<StorageCategory>,
    pub(super) partial: bool,
    pub(super) inode: Option<InodeNumber>,
    pub(super) sums: Option<SubtreeSums>,
}

impl IndexCandidate {
    /// The order of the index: a larger allocated size first, then a
    /// smaller depth, then the path. `Greater` is kept first.
    fn rank(&self, other: &Self) -> Ordering {
        self.allocated_bytes
            .cmp(&other.allocated_bytes)
            .then_with(|| other.depth.cmp(&self.depth))
            .then_with(|| other.path.cmp(&self.path))
    }
}

/// A candidate in the heap, ordered by [`IndexCandidate::rank`].
#[derive(Debug, PartialEq, Eq)]
struct Ranked(IndexCandidate);

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.rank(&other.0)
    }
}

/// The builder of the index of one scan.
#[derive(Debug)]
pub(super) struct IndexBuilder {
    limit: usize,
    /// The kept candidates; the top of the heap is the smallest one.
    kept: BinaryHeap<Reverse<Ranked>>,
    omitted: u64,
}

impl IndexBuilder {
    /// A builder that keeps at most `limit` directories, or `None` for a
    /// limit of 0.
    pub(super) fn new(limit: usize) -> Option<Self> {
        (limit > 0).then(|| Self {
            limit,
            kept: BinaryHeap::new(),
            omitted: 0,
        })
    }

    /// Offers one measured directory.
    pub(super) fn offer(&mut self, candidate: IndexCandidate) {
        if self.kept.len() < self.limit {
            self.kept.push(Reverse(Ranked(candidate)));
            return;
        }
        self.omitted = self.omitted.saturating_add(1);
        let replaces: bool = self
            .kept
            .peek()
            .is_some_and(|Reverse(smallest)| candidate.rank(&smallest.0) == Ordering::Greater);
        if replaces {
            self.kept.pop();
            self.kept.push(Reverse(Ranked(candidate)));
        }
    }

    pub(super) fn add_omitted(&mut self, count: u64) {
        self.omitted = self.omitted.saturating_add(count);
    }

    /// The rows of the index, the root first and each row after its parent,
    /// and the summary. A kept directory whose parent is not kept, which the
    /// order prevents unless a total overflowed, is omitted with the
    /// directories below it.
    pub(super) fn finish(self) -> (Vec<IndexedDirectory>, DirectoryIndexSummary) {
        let mut candidates: Vec<IndexCandidate> = self
            .kept
            .into_iter()
            .map(|Reverse(Ranked(candidate))| candidate)
            .collect();
        candidates.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.path.cmp(&b.path)));
        let mut omitted: u64 = self.omitted;
        let mut positions: HashMap<Vec<u8>, u32> = HashMap::with_capacity(candidates.len());
        let mut rows: Vec<IndexedDirectory> = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let (parent, name): (Option<u32>, Vec<u8>) = if rows.is_empty() {
                if candidate.depth != 0 {
                    omitted = omitted.saturating_add(1);
                    continue;
                }
                (None, Vec::new())
            } else {
                let path: &[u8] = trimmed(&candidate.path);
                let Some(split) = path.iter().rposition(|byte| *byte == b'/') else {
                    omitted = omitted.saturating_add(1);
                    continue;
                };
                let parent_path: &[u8] = if split == 0 {
                    b"/"
                } else {
                    trimmed(&path[..split])
                };
                let Some(parent) = positions.get(parent_path) else {
                    omitted = omitted.saturating_add(1);
                    continue;
                };
                (Some(*parent), path[split + 1..].to_vec())
            };
            let Ok(position) = u32::try_from(rows.len()) else {
                omitted = omitted.saturating_add(1);
                continue;
            };
            rows.push(IndexedDirectory {
                parent,
                name,
                logical_bytes: candidate.logical_bytes,
                allocated_bytes: candidate.allocated_bytes,
                entries: candidate.entries,
                file_logical_bytes: candidate.file_logical_bytes,
                file_allocated_bytes: candidate.file_allocated_bytes,
                files: candidate.files,
                subdirectories: candidate.subdirectories,
                modified: candidate.modified,
                category: candidate.category,
                partial: candidate.partial,
                inode: candidate.inode,
                sums: candidate.sums,
            });
            positions.insert(trimmed(&candidate.path).to_vec(), position);
        }
        let summary = DirectoryIndexSummary {
            limit: self.limit,
            indexed: EntryCount::new(u64::try_from(rows.len()).unwrap_or(u64::MAX)),
            omitted: EntryCount::new(omitted),
        };
        (rows, summary)
    }
}

#[cfg(test)]
mod tests {
    use svalnir_core::quantity::{Bytes, EntryCount};

    use super::{IndexBuilder, IndexCandidate};

    fn candidate(path: &str, depth: u32, allocated: u64) -> IndexCandidate {
        IndexCandidate {
            path: path.as_bytes().to_vec(),
            depth,
            logical_bytes: Bytes::new(allocated),
            allocated_bytes: Bytes::new(allocated),
            entries: EntryCount::ZERO,
            file_logical_bytes: Bytes::ZERO,
            file_allocated_bytes: Bytes::ZERO,
            files: EntryCount::ZERO,
            subdirectories: EntryCount::ZERO,
            modified: None,
            category: None,
            partial: false,
            inode: None,
            sums: None,
        }
    }

    #[test]
    fn the_bound_keeps_the_largest_directories_as_a_tree() {
        let mut builder = IndexBuilder::new(3).unwrap();
        // Post-order, as a scan gives them; equal sizes keep the parent.
        builder.offer(candidate("/r/a/deep", 2, 50));
        builder.offer(candidate("/r/a", 1, 50));
        builder.offer(candidate("/r/b", 1, 10));
        builder.offer(candidate("/r/c", 1, 30));
        builder.offer(candidate("/r", 0, 100));
        let (rows, summary) = builder.finish();
        assert_eq!(summary.indexed, EntryCount::new(3));
        assert_eq!(summary.omitted, EntryCount::new(2));
        let names: Vec<(Option<u32>, &[u8])> = rows
            .iter()
            .map(|row| (row.parent, row.name.as_slice()))
            .collect();
        assert_eq!(
            names,
            vec![(None, &b""[..]), (Some(0), b"a"), (Some(1), b"deep")]
        );
    }

    #[test]
    fn a_limit_of_zero_keeps_no_index() {
        assert!(IndexBuilder::new(0).is_none());
    }

    #[test]
    fn a_root_at_the_file_system_root_has_children() {
        let mut builder = IndexBuilder::new(10).unwrap();
        builder.offer(candidate("/x", 1, 5));
        builder.offer(candidate("/", 0, 9));
        let (rows, _) = builder.finish();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].parent, Some(0));
        assert_eq!(rows[1].name, b"x");
    }

    #[test]
    fn a_root_with_a_slash_at_the_end_keeps_its_children() {
        let mut builder = IndexBuilder::new(10).unwrap();
        builder.offer(candidate("/r//a", 1, 5));
        builder.offer(candidate("/r//", 0, 9));
        let (rows, summary) = builder.finish();
        assert_eq!(rows.len(), 2);
        assert_eq!(summary.omitted, EntryCount::ZERO);
        assert_eq!(rows[1].name, b"a");
    }
}
