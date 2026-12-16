//! The check of a step of a duplicate plan, immediately before the step
//! (`docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`, duplicate plan).
//!
//! The check opens the kept copy and the target with no symbolic link
//! followed at the last name and reads each one in full. The kept copy must
//! have its sealed object, the sealed size, and the sealed content digest.
//! The target must have its sealed object, a link count of 1, the sealed
//! size, and the sealed content digest. The check changes no file.

use std::path::Path;

use svalnir_core::action::DuplicateTarget;
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::FileObjectEvidence;

use super::read::{self, OpenFile, ReadProblem};
use crate::rules::projects::UnitRecheck;

/// The kept copy is absent.
pub const KEPT_COPY_ABSENT: &str = "duplicate_kept_copy_absent";
/// The kept copy is a different object, or is not a regular file.
pub const KEPT_COPY_REPLACED: &str = "duplicate_kept_copy_replaced";
/// The size or the content of the kept copy is not the sealed value.
pub const KEPT_COPY_CHANGED: &str = "duplicate_kept_copy_changed";
/// The target is a different object, or its size or content is not the
/// sealed value.
pub const TARGET_CHANGED: &str = "duplicate_target_changed";
/// The target has a link count above 1.
pub const TARGET_LINKED: &str = "duplicate_target_linked";
/// A read failed, or a file is dataless.
pub const CHECK_FAILED: &str = "duplicate_check_failed";

/// Why one file does not have the sealed content.
enum Difference {
    /// The name is absent.
    Absent,
    /// The name is a different object, or not a regular file.
    Replaced,
    /// The object has more than one name.
    Linked,
    /// The size or the content differs.
    Changed,
    /// A read failed, or the file is dataless.
    Failed,
}

/// Compares the file at `path` with the sealed object, size, and digest.
/// A target needs a link count of 1; a kept copy does not.
fn compare(
    path: &Path,
    object: &FileObjectEvidence,
    sealed: &DuplicateTarget,
    one_link: bool,
    stop: &dyn Fn() -> bool,
) -> Result<OpenFile, Difference> {
    let _no_materialization = read::materialization_off();
    let file: OpenFile = match read::open(path) {
        Ok(file) => file,
        Err(ReadProblem::Absent) => return Err(Difference::Absent),
        Err(ReadProblem::NotRegular) => return Err(Difference::Replaced),
        Err(_) => return Err(Difference::Failed),
    };
    if &file.stamp.object != object {
        return Err(Difference::Replaced);
    }
    if one_link && file.stamp.links != 1 {
        return Err(Difference::Linked);
    }
    if file.stamp.size != sealed.logical_bytes.get() {
        return Err(Difference::Changed);
    }
    let digest: ContentDigest = match file.content_digest(stop) {
        Ok((digest, _)) => digest,
        Err(ReadProblem::Changed) => return Err(Difference::Changed),
        Err(_) => return Err(Difference::Failed),
    };
    match file.stamp_now() {
        Ok(stamp) if stamp == file.stamp => {}
        Ok(_) | Err(ReadProblem::Changed) => return Err(Difference::Changed),
        Err(_) => return Err(Difference::Failed),
    }
    if digest == sealed.content {
        Ok(file)
    } else {
        Err(Difference::Changed)
    }
}

/// The check of the step of the target at `target` with the object
/// `target_object` and the sealed evidence `sealed`. The kept copy is read
/// first, then the target; `stop` is read between the blocks of each read,
/// and a stopped read fails the check. An absent target gives
/// [`UnitRecheck::Absent`];
/// only [`UnitRecheck::Passed`] permits the step.
pub fn recheck(
    target: &Path,
    target_object: Option<&FileObjectEvidence>,
    sealed: &DuplicateTarget,
    stop: &dyn Fn() -> bool,
) -> UnitRecheck {
    let Some(target_object) = target_object else {
        return UnitRecheck::Refused(TARGET_CHANGED);
    };
    if &sealed.kept.object == target_object {
        return UnitRecheck::Refused(KEPT_COPY_REPLACED);
    }
    let kept = match compare(
        &sealed.kept.path.to_path_buf(),
        &sealed.kept.object,
        sealed,
        false,
        stop,
    ) {
        Ok(file) => file,
        Err(Difference::Absent) => return UnitRecheck::Refused(KEPT_COPY_ABSENT),
        Err(Difference::Replaced) => return UnitRecheck::Refused(KEPT_COPY_REPLACED),
        Err(Difference::Changed | Difference::Linked) => {
            return UnitRecheck::Refused(KEPT_COPY_CHANGED);
        }
        Err(Difference::Failed) => return UnitRecheck::Unknown(CHECK_FAILED),
    };
    match compare(target, target_object, sealed, true, stop) {
        Ok(current) => {
            let kept_path = sealed.kept.path.to_path_buf();
            match read::stamp_at(&kept_path) {
                Err(ReadProblem::Absent) => return UnitRecheck::Refused(KEPT_COPY_ABSENT),
                Err(ReadProblem::NotRegular) => return UnitRecheck::Refused(KEPT_COPY_REPLACED),
                Err(_) => return UnitRecheck::Unknown(CHECK_FAILED),
                Ok(stamp) if stamp.object != kept.stamp.object => {
                    return UnitRecheck::Refused(KEPT_COPY_REPLACED);
                }
                Ok(stamp) if stamp != kept.stamp => return UnitRecheck::Refused(KEPT_COPY_CHANGED),
                Ok(_) => {}
            }
            if !matches!(read::stamp_at(target),Ok(stamp) if stamp == current.stamp) {
                return UnitRecheck::Refused(TARGET_CHANGED);
            }
            UnitRecheck::Passed
        }
        Err(Difference::Absent) => UnitRecheck::Absent,
        Err(Difference::Replaced | Difference::Changed) => UnitRecheck::Refused(TARGET_CHANGED),
        Err(Difference::Linked) => UnitRecheck::Refused(TARGET_LINKED),
        Err(Difference::Failed) => UnitRecheck::Unknown(CHECK_FAILED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use svalnir_core::{action::KeptCopy, file::LosslessPath, id::TargetId, quantity::Bytes};

    #[test]
    fn a_kept_copy_replaced_during_the_target_read_refuses_trash() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("kept");
        let target = dir.path().join("target");
        for path in [&kept, &target] {
            std::fs::write(path, b"copy").unwrap();
        }
        let sealed = DuplicateTarget {
            target_id: TargetId::new("copy").unwrap(),
            content: ContentDigest::of_bytes(b"copy"),
            logical_bytes: Bytes::new(4),
            kept: KeptCopy {
                path: LosslessPath::from_path(&kept).unwrap(),
                object: read::stamp_at(&kept).unwrap().object,
            },
        };
        let object = read::stamp_at(&target).unwrap().object;
        assert_eq!(
            recheck(&target, Some(&object), &sealed, &|| false),
            UnitRecheck::Passed
        );
        let calls = Cell::new(0);
        let stop = || {
            calls.set(calls.get() + 1);
            if calls.get() == 3 {
                std::fs::rename(&kept, dir.path().join("other")).unwrap();
                std::fs::write(&kept, b"edit").unwrap();
            }
            false
        };
        assert_eq!(
            recheck(&target, Some(&object), &sealed, &stop),
            UnitRecheck::Refused(KEPT_COPY_REPLACED)
        );
    }
}
