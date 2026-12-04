use serde::{Deserialize, Serialize};

use crate::file::{FileObjectEvidence, LosslessPath};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UninstallBinding {
    pub bundle: LosslessPath,
    pub identifier: String,
    pub bundle_object: FileObjectEvidence,
}

impl UninstallBinding {
    #[must_use]
    pub fn is_admissible(&self) -> bool {
        self.bundle.as_bytes().starts_with(b"/")
            && crate::app::is_valid_identifier(&self.identifier)
    }
}
