//! The uninstall binding of the plan that moves one application and its
//! selected data to the Trash (`docs/ACTION_CONTRACTS.md` section 7,
//! "Uninstall plan of one application"; backlog task `APP-05`).
//!
//! The binding is the sealed evidence of the application: the bundle path,
//! the bundle identifier, and the identity of the bundle object. The first
//! target of the plan is the bundle; the coordinator runs the use check of
//! the bundle before each step. This module has the type and the checks
//! that need no observation only.

use serde::{Deserialize, Serialize};

use crate::file::{FileObjectEvidence, LosslessPath};

/// The sealed evidence of the application of an uninstall plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UninstallBinding {
    /// The absolute path of the bundle.
    pub bundle: LosslessPath,
    /// The bundle identifier.
    pub identifier: String,
    /// The device and the inode of the bundle directory.
    pub bundle_object: FileObjectEvidence,
}

impl UninstallBinding {
    /// Whether a plan can have the binding: the bundle path is absolute
    /// and the identifier has the form of a bundle identifier
    /// ([`crate::app::is_valid_identifier`]).
    #[must_use]
    pub fn is_admissible(&self) -> bool {
        self.bundle.as_bytes().starts_with(b"/")
            && crate::app::is_valid_identifier(&self.identifier)
    }
}
