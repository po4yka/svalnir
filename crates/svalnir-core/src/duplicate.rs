//! The result of a duplicate detection (`docs/RESOURCE_MODEL.md` section 8,
//! "Duplicate files").
//!
//! A result has the groups of regular files with the same content below one
//! root, with the accounting of each group: the logical size of one file,
//! the allocated and private allocated bytes of each member, and the bytes
//! that a removal of each member except one returns, as the lower figure. A
//! result is an observation. It authorizes nothing: a plan reads each member
//! again, and the coordinator reads the target and its kept copy again
//! before each step.
//!
//! This module has the types and the pure accounting only. The detection
//! is in the agent library.

use serde::{Deserialize, Serialize};

use crate::action::FileTimestamp;
use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{DuplicateResultId, ScanId};
use crate::process::Uid;
use crate::quantity::{Bytes, EntryCount, Nanoseconds};
use crate::time::WallTime;

/// The schema version of a duplicate result. A result of a different
/// version is refused, with no migration.
pub const DUPLICATE_RESULT_SCHEMA_VERSION: u32 = 1;

/// The default minimum logical size of a candidate: 1 MiB.
pub const DEFAULT_MIN_SIZE: Bytes = Bytes::new(1024 * 1024);

/// The default largest number of candidates.
pub const DEFAULT_MAX_CANDIDATES: u64 = 1_000_000;

/// The default largest number of groups in a result.
pub const DEFAULT_MAX_GROUPS: u32 = 10_000;

/// The default largest number of members of one group in a result.
pub const DEFAULT_MAX_MEMBERS: u32 = 1_000;

/// How a detection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateCompletion {
    /// The detection examined each file of the source.
    Complete,
    /// The walk has a region that it could not read.
    Partial,
    /// The detection stopped at the bound of the candidates or of the
    /// names of the walk.
    LimitReached,
    /// The detection stopped at its longest duration.
    DeadlineReached,
    /// The caller cancelled the detection.
    Cancelled,
}

impl DuplicateCompletion {
    /// Whether the detection examined each file of the source.
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// The files that a detection examined.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DuplicateSource {
    /// The files below a root directory that the user named.
    Root,
    /// The large files of a saved scan.
    Scan {
        /// The saved scan.
        scan_id: ScanId,
    },
}

/// The bounds of a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateLimits {
    /// The minimum logical size of a candidate. At least 1 byte.
    pub min_size: Bytes,
    /// The largest number of names that the walk examines.
    pub max_entries: EntryCount,
    /// The largest number of candidates.
    pub max_candidates: u64,
    /// The longest duration, or `None` for no bound.
    pub max_duration: Option<Nanoseconds>,
    /// The largest number of groups in the result.
    pub max_groups: u32,
    /// The largest number of members of one group in the result.
    pub max_members: u32,
}

/// The counts of a detection. Each count is of files, except `bytes_read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateCounts {
    /// The regular files that the detection examined.
    pub files_examined: u64,
    /// The files that are candidates.
    pub candidates: u64,
    /// The files below the minimum size.
    pub below_minimum_size: u64,
    /// The files with a link count above 1.
    pub hard_linked: u64,
    /// The files that the catalog of protected file locations protects, or
    /// whose protection is not known.
    pub protected: u64,
    /// The files in a Git repository.
    pub in_repository: u64,
    /// The dataless files.
    pub dataless: u64,
    /// The files that the detection could not open or read.
    pub not_readable: u64,
    /// The files that changed between the walk and their first read, or
    /// between two reads, outside a group of the content stage.
    pub changed: u64,
    /// The files whose samples the detection read.
    pub sampled: u64,
    /// The files that the detection read in full.
    pub read_in_full: u64,
    /// The bytes that the detection read.
    pub bytes_read: Bytes,
}

/// A figure of bytes, or the stable name of the cause that it is not
/// known. An unavailable figure is never zero.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ByteFigure {
    /// The figure.
    Available {
        /// The bytes.
        bytes: Bytes,
    },
    /// The cause that the figure is not known.
    Unavailable {
        /// The stable name of the cause.
        cause: String,
    },
}

impl ByteFigure {
    /// The bytes of an available figure.
    pub const fn value(&self) -> Option<Bytes> {
        match self {
            Self::Available { bytes } => Some(*bytes),
            Self::Unavailable { .. } => None,
        }
    }
}

/// One file of a group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateMember {
    /// The absolute path of the file.
    pub path: LosslessPath,
    /// The device and the inode of the file.
    pub object: FileObjectEvidence,
    /// The owner of the file.
    pub owner: Uid,
    /// The modification time of the file at the detection.
    pub modified: FileTimestamp,
    /// The status change time of the file at the detection.
    pub changed: FileTimestamp,
    /// The allocated bytes of the file.
    pub allocated_bytes: Bytes,
    /// The private allocated bytes of the file: the bytes that only this
    /// file uses.
    pub private_bytes: ByteFigure,
    /// True when the file is a member of an APFS clone family.
    pub clone_family: bool,
    /// The clone family identity of the volume, for the accounting of the
    /// group only. It is not in the JSON encoding.
    #[serde(skip)]
    pub clone_id: Option<u64>,
    /// True when a path of `[protections].excluded_paths` covers the file:
    /// no plan moves it, and a plan can keep it.
    pub excluded_path: bool,
}

/// A group of files with the same content.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateGroup {
    /// The SHA-256 of the full content of each member.
    pub digest: ContentDigest,
    /// The logical size of each member.
    pub logical_bytes: Bytes,
    /// The members, in the sequence of their paths. At least two.
    pub members: Vec<DuplicateMember>,
    /// The members above the bound of the members of one group.
    pub members_omitted: u64,
    /// The bytes that a removal of each member except one returns, as the
    /// lower figure ([`group_reclaim`]).
    pub reclaim: ByteFigure,
    /// True when two members have the same clone family.
    pub clones: bool,
}

/// The bytes that a removal of each member of `members` except one returns,
/// as the lower figure: the sum of the private allocated bytes of the
/// members minus the largest private allocated bytes of one member. When
/// the private bytes of one member are unavailable, the figure is
/// unavailable with the first cause.
pub fn group_reclaim(members: &[DuplicateMember]) -> ByteFigure {
    let mut sum: u64 = 0;
    let mut largest: u64 = 0;
    for member in members {
        match &member.private_bytes {
            ByteFigure::Available { bytes } => {
                sum = sum.saturating_add(bytes.get());
                largest = largest.max(bytes.get());
            }
            ByteFigure::Unavailable { cause } => {
                return ByteFigure::Unavailable {
                    cause: cause.clone(),
                };
            }
        }
    }
    ByteFigure::Available {
        bytes: Bytes::new(sum.saturating_sub(largest)),
    }
}

/// Whether two members of `members` have the same clone family.
pub fn has_clones(members: &[DuplicateMember]) -> bool {
    let mut families: Vec<u64> = members
        .iter()
        .filter_map(|member| member.clone_id)
        .collect();
    families.sort_unstable();
    families.windows(2).any(|pair| pair[0] == pair[1])
}

/// A region of the walk that the detection could not read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateRegion {
    /// The path of the region.
    pub path: LosslessPath,
    /// The stable name of the cause, as the scan gives it.
    pub cause: String,
}

/// The result of one duplicate detection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateResult {
    /// [`DUPLICATE_RESULT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// The identity of the result.
    pub result_id: DuplicateResultId,
    /// The files that the detection examined.
    pub source: DuplicateSource,
    /// The root directory: the root that the user named, or the root of
    /// the saved scan.
    pub root: LosslessPath,
    /// The device and the inode of the root at the detection.
    pub root_object: FileObjectEvidence,
    /// The time that the detection started.
    pub started: Option<WallTime>,
    /// The time that the detection ended.
    pub finished: Option<WallTime>,
    /// How the detection ended.
    pub completion: DuplicateCompletion,
    /// The bounds.
    pub limits: DuplicateLimits,
    /// The counts.
    pub counts: DuplicateCounts,
    /// The regions of the walk that the detection could not read.
    pub regions: Vec<DuplicateRegion>,
    /// The regions above the bound of the recorded regions.
    pub regions_omitted: u64,
    /// The groups, the larger reclaim first.
    pub groups: Vec<DuplicateGroup>,
    /// The groups that the confirmation dropped: a member changed during
    /// the detection, or was not readable.
    pub groups_dropped: u64,
    /// The groups above the bound of the groups.
    pub groups_omitted: u64,
    /// The sum of the reclaim of the groups with a reclaim figure.
    pub reclaim_total: Bytes,
    /// The number of groups with no reclaim figure.
    pub reclaim_unavailable: u64,
}

impl DuplicateResult {
    /// The group and the member whose path is `path`.
    pub fn member(&self, path: &LosslessPath) -> Option<(&DuplicateGroup, &DuplicateMember)> {
        self.groups.iter().find_map(|group| {
            group
                .members
                .iter()
                .find(|member| &member.path == path)
                .map(|member| (group, member))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ByteFigure, DuplicateMember, group_reclaim, has_clones};
    use crate::action::FileTimestamp;
    use crate::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
    use crate::process::Uid;
    use crate::quantity::Bytes;

    fn member(inode: u64, private: Option<u64>, clone_id: Option<u64>) -> DuplicateMember {
        DuplicateMember {
            path: LosslessPath::from_bytes(format!("/tmp/{inode}").into_bytes()).unwrap(),
            object: FileObjectEvidence {
                device: DeviceNumber::new(1),
                inode: InodeNumber::new(inode),
            },
            owner: Uid::new(501),
            modified: FileTimestamp {
                seconds: 0,
                nanoseconds: 0,
            },
            changed: FileTimestamp {
                seconds: 0,
                nanoseconds: 0,
            },
            allocated_bytes: Bytes::new(4096),
            private_bytes: private.map_or_else(
                || ByteFigure::Unavailable {
                    cause: "not_reported".to_owned(),
                },
                |bytes| ByteFigure::Available {
                    bytes: Bytes::new(bytes),
                },
            ),
            clone_family: clone_id.is_some(),
            clone_id,
            excluded_path: false,
        }
    }

    #[test]
    fn the_reclaim_keeps_the_largest_private_part() {
        let members = [
            member(1, Some(100), None),
            member(2, Some(300), None),
            member(3, Some(200), None),
        ];
        assert_eq!(group_reclaim(&members).value(), Some(Bytes::new(300)));
        assert!(!has_clones(&members));
    }

    #[test]
    fn a_group_of_clones_has_no_reclaim() {
        let members = [member(1, Some(0), Some(9)), member(2, Some(0), Some(9))];
        assert_eq!(group_reclaim(&members).value(), Some(Bytes::ZERO));
        assert!(has_clones(&members));
    }

    #[test]
    fn an_unknown_private_part_makes_the_reclaim_unavailable_and_not_zero() {
        let members = [member(1, Some(100), None), member(2, None, None)];
        assert_eq!(
            group_reclaim(&members),
            ByteFigure::Unavailable {
                cause: "not_reported".to_owned()
            }
        );
    }
}
