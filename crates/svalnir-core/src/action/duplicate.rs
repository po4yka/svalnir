use serde::{Deserialize, Serialize};

use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{DuplicateResultId, TargetId};
use crate::quantity::Bytes;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptCopy {
    pub path: LosslessPath,
    pub object: FileObjectEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateTarget {
    pub target_id: TargetId,
    pub content: ContentDigest,
    pub logical_bytes: Bytes,
    pub kept: KeptCopy,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateBinding {
    pub result_id: DuplicateResultId,
    pub targets: Vec<DuplicateTarget>,
}

impl DuplicateBinding {
    pub fn target(&self, target_id: &TargetId) -> Option<&DuplicateTarget> {
        self.targets
            .iter()
            .find(|target| &target.target_id == target_id)
    }
}
