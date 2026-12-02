//! The duplicate binding of a plan that moves copies of duplicate groups to
//! the Trash (`docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`,
//! duplicate plan; `docs/RESOURCE_MODEL.md` section 8, "Duplicate files").
//!
//! For each target, the binding has the content digest and the logical
//! size from the detection, and one kept copy: a second member of the same
//! group, which must exist and have the same content immediately before the
//! step. The coordinator reads the two files again before each step and
//! compares them with this record. This module has the types and the checks
//! that need no observation only.

use serde::{Deserialize, Serialize};

use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{DuplicateResultId, TargetId};
use crate::quantity::Bytes;

/// The copy of a group that a plan keeps for one target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptCopy {
    /// The absolute path of the kept copy, with no `.` and no `..`
    /// component.
    pub path: LosslessPath,
    /// The device and the inode of the kept copy.
    pub object: FileObjectEvidence,
}

/// The sealed evidence of one target of a duplicate plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateTarget {
    /// The target that the evidence is for.
    pub target_id: TargetId,
    /// The SHA-256 of the full content of the group at the detection.
    pub content: ContentDigest,
    /// The logical size of each member of the group.
    pub logical_bytes: Bytes,
    /// The copy that stays.
    pub kept: KeptCopy,
}

/// The sealed duplicate binding of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateBinding {
    /// The duplicate result that the user selected the targets from.
    pub result_id: DuplicateResultId,
    /// One record for each target of the plan, in the sequence of the
    /// targets.
    pub targets: Vec<DuplicateTarget>,
}

impl DuplicateBinding {
    /// The record of `target_id`.
    pub fn target(&self, target_id: &TargetId) -> Option<&DuplicateTarget> {
        self.targets
            .iter()
            .find(|target| &target.target_id == target_id)
    }
}
