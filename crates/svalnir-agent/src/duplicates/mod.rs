//! Duplicate files (`docs/RESOURCE_MODEL.md` section 8, "Duplicate files";
//! backlog tasks `DUP-01` and `DUP-02`).
//!
//! - [`find_duplicates`] is the read-only detection: a bounded,
//!   cancellable job that finds the groups of regular files with the same
//!   content below one root, or among the large files of a saved scan. It
//!   opens each file for reading only, follows no symbolic link at the last
//!   name, and starts no download of a dataless file.
//! - [`store`] saves a result in the state directory and reads it again.
//! - [`recheck()`] is the check of a step of a duplicate plan, which the
//!   coordinator makes immediately before the step: the target and its kept
//!   copy must have the sealed objects and the sealed content
//!   (`docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`, duplicate plan).
//!
//! A file with a link count above 1 is not a candidate, because the
//! removal of one name returns no storage. The reclaim of a group is the
//! lower figure from the private allocated bytes of its members, so an
//! APFS clone, whose blocks are shared, adds zero or near zero.

mod detect;
mod read;
pub mod recheck;
pub mod store;

#[cfg(test)]
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) mod tests;

pub use detect::{
    DetectionError, DetectionObserver, DetectionRequest, DetectionSource, DetectionStage,
    NoDetectionObserver, find_duplicates,
};
pub(crate) use read::{ReadProblem, Stamp, object_of, stamp_at};
pub use recheck::recheck;

/// Whether `path` is in a Trash: a component of it is `.Trash` (the Trash
/// of the user and of iCloud Drive) or `.Trashes` (the Trash of a volume).
/// A file in a Trash is not a candidate, and a plan never keeps it: the
/// Trash can be emptied.
pub(crate) fn in_trash(path: &std::path::Path) -> bool {
    path.components()
        .any(|component| matches!(component.as_os_str().to_str(), Some(".Trash" | ".Trashes")))
}
