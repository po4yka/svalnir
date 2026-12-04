use serde::{Deserialize, Serialize};

use crate::action::FileTimestamp;
use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{DuplicateResultId, ScanId};
use crate::process::Uid;
use crate::quantity::{Bytes, EntryCount, Nanoseconds};
use crate::time::WallTime;

pub const DUPLICATE_RESULT_SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_MIN_SIZE: Bytes = Bytes::new(1024 * 1024);

pub const DEFAULT_MAX_CANDIDATES: u64 = 1_000_000;

pub const DEFAULT_MAX_GROUPS: u32 = 10_000;

pub const DEFAULT_MAX_MEMBERS: u32 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateCompletion {
    Complete,
    Partial,
    LimitReached,
    DeadlineReached,
    Cancelled,
}

impl DuplicateCompletion {
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DuplicateSource {
    Root,
    Scan { scan_id: ScanId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateLimits {
    pub min_size: Bytes,
    pub max_entries: EntryCount,
    pub max_candidates: u64,
    pub max_duration: Option<Nanoseconds>,
    pub max_groups: u32,
    pub max_members: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateCounts {
    pub files_examined: u64,
    pub candidates: u64,
    pub below_minimum_size: u64,
    pub hard_linked: u64,
    pub protected: u64,
    pub in_repository: u64,
    pub dataless: u64,
    pub not_readable: u64,
    pub changed: u64,
    pub sampled: u64,
    pub read_in_full: u64,
    pub bytes_read: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ByteFigure {
    Available { bytes: Bytes },
    Unavailable { cause: String },
}

impl ByteFigure {
    pub const fn value(&self) -> Option<Bytes> {
        match self {
            Self::Available { bytes } => Some(*bytes),
            Self::Unavailable { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateMember {
    pub path: LosslessPath,
    pub object: FileObjectEvidence,
    pub owner: Uid,
    pub modified: FileTimestamp,
    pub changed: FileTimestamp,
    pub allocated_bytes: Bytes,
    pub private_bytes: ByteFigure,
    pub clone_family: bool,
    #[serde(skip)]
    pub clone_id: Option<u64>,
    pub excluded_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateGroup {
    pub digest: ContentDigest,
    pub logical_bytes: Bytes,
    pub members: Vec<DuplicateMember>,
    pub members_omitted: u64,
    pub reclaim: ByteFigure,
    pub clones: bool,
}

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

pub fn has_clones(members: &[DuplicateMember]) -> bool {
    let mut families: Vec<u64> = members
        .iter()
        .filter_map(|member| member.clone_id)
        .collect();
    families.sort_unstable();
    families.windows(2).any(|pair| pair[0] == pair[1])
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateRegion {
    pub path: LosslessPath,
    pub cause: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateResult {
    pub schema_version: u32,
    pub result_id: DuplicateResultId,
    pub source: DuplicateSource,
    pub root: LosslessPath,
    pub root_object: FileObjectEvidence,
    pub started: Option<WallTime>,
    pub finished: Option<WallTime>,
    pub completion: DuplicateCompletion,
    pub limits: DuplicateLimits,
    pub counts: DuplicateCounts,
    pub regions: Vec<DuplicateRegion>,
    pub regions_omitted: u64,
    pub groups: Vec<DuplicateGroup>,
    pub groups_dropped: u64,
    pub groups_omitted: u64,
    pub reclaim_total: Bytes,
    pub reclaim_unavailable: u64,
}

impl DuplicateResult {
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
