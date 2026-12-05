//! The result digest of a scan.
//!
//! The digest binds the measured content of a [`ScanResult`] and nothing
//! that changes from one run to the next run: the scan identity, the times,
//! the duration, the device and inode numbers, and the path of the root are
//! not in it. Each path is relative to the root. Two scans of trees with
//! the same content, at two different paths, thus have the same digest, and
//! two scan methods that measure one tree the same way have the same digest.
//!
//! `docs/VALIDATION.md` section 10 ("Scan benchmark and parity") gives the
//! procedure that uses the digest. A digest is evidence for a comparison
//! only. It is not a performance result and not an authorization.

use std::fmt::Write as _;

use serde::Serialize;
use svalnir_core::digest::ContentDigest;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};

use super::model::{
    CategoryBreakdown, CategoryTotal, CategoryUnavailable, PrivateAllocation, RegionCause,
    ScanCompletion, ScanLimits, ScanResult, ScanTotals, SharedStorageEvidence,
};
use svalnir_core::storage::{Confidence, FileKind, StorageCategory};
use svalnir_core::time::WallTime;

/// The version of the digest encoding. A change of the encoded content makes a
/// new version, and digests of two versions are not comparable.
pub const SCAN_DIGEST_VERSION: u32 = 4;

/// A path relative to the root of the scan: the UTF-8 text, or `hex:` and
/// the bytes in lowercase hexadecimal digits when the bytes are not UTF-8.
/// The root itself is the empty text.
fn relative(root: &[u8], path: &[u8]) -> String {
    let tail: &[u8] = path.strip_prefix(root).unwrap_or(path);
    let tail: &[u8] = tail.strip_prefix(b"/").unwrap_or(tail);
    if let Ok(text) = std::str::from_utf8(tail) {
        return text.to_owned();
    }
    let mut text = String::from("hex:");
    for byte in tail {
        // Writing to a `String` does not fail.
        let _written: std::fmt::Result = write!(text, "{byte:02x}");
    }
    text
}

#[derive(Serialize)]
struct FileView {
    path: String,
    logical_bytes: Bytes,
    allocated_bytes: Bytes,
    link_count: EntryCount,
    kind: FileKind,
    modified: Option<WallTime>,
    accessed: Option<WallTime>,
}

#[derive(Serialize)]
struct DirectoryView {
    path: String,
    logical_bytes: Bytes,
    allocated_bytes: Bytes,
    entries: EntryCount,
    coverage: Coverage,
}

#[derive(Serialize)]
struct RegionView {
    path: String,
    cause: RegionCause,
    native_errno: Option<i32>,
}

#[derive(Serialize)]
struct LocationView {
    path: String,
    rule: String,
    category: StorageCategory,
    confidence: Confidence,
    logical_bytes: Bytes,
    allocated_bytes: Bytes,
    entries: EntryCount,
    coverage: Coverage,
}

#[derive(Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
enum CategoriesView {
    Available {
        list_version: u32,
        totals: Vec<CategoryTotal>,
        locations: Vec<LocationView>,
        locations_omitted: EntryCount,
    },
    Unavailable {
        cause: CategoryUnavailable,
    },
}

/// The bounds of a result that the digest binds: each field of
/// [`ScanLimits`] in its sequence, but the worker count, which changes the
/// time of a scan and not its result (`docs/RESOURCE_MODEL.md` section 8,
/// "Parallel measurement"). The encoding is the encoding of digest
/// version 4.
#[derive(Serialize)]
#[expect(
    clippy::struct_field_names,
    reason = "the names are the serialized names of the ScanLimits fields"
)]
struct LimitsView {
    max_depth: u32,
    max_entries: EntryCount,
    max_largest_files: usize,
    max_largest_directories: usize,
    max_recorded_regions: usize,
    max_recorded_boundaries: usize,
    max_hard_link_objects: usize,
    max_recognized_locations: usize,
    max_duration: Option<Nanoseconds>,
}

impl LimitsView {
    fn of(limits: &ScanLimits) -> Self {
        let ScanLimits {
            max_depth,
            max_entries,
            max_largest_files,
            max_largest_directories,
            max_recorded_regions,
            max_recorded_boundaries,
            max_hard_link_objects,
            max_recognized_locations,
            max_duration,
            workers: _,
            max_indexed_directories: _,
            kind_files: _,
        } = *limits;
        Self {
            max_depth,
            max_entries,
            max_largest_files,
            max_largest_directories,
            max_recorded_regions,
            max_recorded_boundaries,
            max_hard_link_objects,
            max_recognized_locations,
            max_duration,
        }
    }
}

/// The content of a result that the digest binds, in a fixed sequence.
#[derive(Serialize)]
struct DigestView {
    digest_version: u32,
    schema_version: u32,
    completion: ScanCompletion,
    coverage: Coverage,
    limits: LimitsView,
    entries_examined: EntryCount,
    totals: ScanTotals,
    shared_storage: SharedStorageEvidence,
    private_allocation: PrivateAllocation,
    largest_files: Vec<FileView>,
    largest_directories: Vec<DirectoryView>,
    boundaries: Vec<String>,
    boundaries_omitted: EntryCount,
    regions: Vec<RegionView>,
    regions_omitted: EntryCount,
    categories: CategoriesView,
}

/// The result digest of `result`: the SHA-256 of the JSON encoding of its
/// measured content, with each path relative to the root.
///
/// # Errors
///
/// Returns the error of the JSON encoder. The encoding of these types does
/// not fail.
pub fn result_digest(result: &ScanResult) -> Result<ContentDigest, serde_json::Error> {
    let root: &[u8] = result.root.as_bytes();
    let view = DigestView {
        digest_version: SCAN_DIGEST_VERSION,
        schema_version: result.schema_version,
        completion: result.completion,
        coverage: result.coverage.clone(),
        limits: LimitsView::of(&result.limits),
        entries_examined: result.entries_examined,
        totals: result.totals,
        shared_storage: result.shared_storage,
        private_allocation: result.private_allocation,
        largest_files: result
            .largest_files
            .iter()
            .map(|file| FileView {
                path: relative(root, file.path.as_bytes()),
                logical_bytes: file.logical_bytes,
                allocated_bytes: file.allocated_bytes,
                link_count: file.link_count,
                kind: file.kind,
                modified: file.modified,
                accessed: file.accessed,
            })
            .collect(),
        largest_directories: result
            .largest_directories
            .iter()
            .map(|directory| DirectoryView {
                path: relative(root, directory.path.as_bytes()),
                logical_bytes: directory.logical_bytes,
                allocated_bytes: directory.allocated_bytes,
                entries: directory.entries,
                coverage: directory.coverage.clone(),
            })
            .collect(),
        boundaries: result
            .boundaries
            .iter()
            .map(|boundary| relative(root, boundary.path.as_bytes()))
            .collect(),
        boundaries_omitted: result.boundaries_omitted,
        regions: result
            .regions
            .iter()
            .map(|region| RegionView {
                path: relative(root, region.path.as_bytes()),
                cause: region.cause,
                native_errno: region.native_errno,
            })
            .collect(),
        regions_omitted: result.regions_omitted,
        categories: match &result.categories {
            CategoryBreakdown::Available {
                list_version,
                totals,
                locations,
                locations_omitted,
            } => CategoriesView::Available {
                list_version: *list_version,
                totals: totals.clone(),
                locations: locations
                    .iter()
                    .map(|location| LocationView {
                        path: relative(root, location.path.as_bytes()),
                        rule: location.rule.clone(),
                        category: location.category,
                        confidence: location.confidence,
                        logical_bytes: location.logical_bytes,
                        allocated_bytes: location.allocated_bytes,
                        entries: location.entries,
                        coverage: location.coverage.clone(),
                    })
                    .collect(),
                locations_omitted: *locations_omitted,
            },
            CategoryBreakdown::Unavailable { cause } => {
                CategoriesView::Unavailable { cause: *cause }
            }
        },
    };
    ContentDigest::of_json(&view)
}

#[cfg(test)]
mod tests {
    use super::relative;

    #[test]
    fn a_path_is_relative_to_the_root() {
        assert_eq!(relative(b"/tmp/a", b"/tmp/a/b/c"), "b/c");
        assert_eq!(relative(b"/tmp/a/", b"/tmp/a/b"), "b");
        assert_eq!(relative(b"/tmp/a", b"/tmp/a"), "");
        assert_eq!(relative(b"/tmp/a", b"/tmp/a/\xff"), "hex:ff");
    }
}
