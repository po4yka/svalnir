//! The manual Trash plan of copies of duplicate groups
//! (`docs/INTERFACES.md` section 4, `--mode trash --duplicates`;
//! `docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`, duplicate plan).
//!
//! The user names members of the groups of a saved duplicate result. Each
//! member of each group with a named member is measured again. For each
//! named member, the kept copy is the first other member of its group, in
//! the sequence of the result, that is not named and that is usable. A
//! selection that names each member of one group is refused, so at least one
//! copy of each group stays. These functions change no file and record
//! nothing.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{DuplicateTarget, FileObjectType, KeptCopy, WorkCharge};
use svalnir_core::digest::ContentDigest;
use svalnir_core::duplicate::{DuplicateGroup, DuplicateMember, DuplicateResult};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{StepId, TargetId};
use svalnir_core::plan::{CleanupEntry, SizeEstimate};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount};

use super::trash::{ScanRoot, ScanRootError, StaleEntry};
use crate::duplicates::{ReadProblem, Stamp, stamp_at};
use crate::platform::volume;
use crate::protection::ProtectedLocations;
use crate::rules::root_id_of;

/// The cleanup root of a duplicate result: its root, with its current
/// identity and its volume.
///
/// # Errors
///
/// Returns why the result has no cleanup root: the root is `/`, is not the
/// directory of the detection, or has no identity.
pub fn result_root(result: &DuplicateResult) -> Result<ScanRoot, ScanRootError> {
    let path: PathBuf = result.root.to_path_buf();
    if path
        .components()
        .all(|part| matches!(part, std::path::Component::RootDir))
    {
        return Err(ScanRootError::RootWithoutComponent);
    }
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| ScanRootError::Stale("the root of the result is not readable"))?;
    let object: FileObjectEvidence = crate::duplicates::object_of(&metadata)
        .filter(|_| metadata.is_dir())
        .ok_or(ScanRootError::Stale(
            "the root of the result is not a directory",
        ))?;
    if object != result.root_object {
        return Err(ScanRootError::Stale(
            "the root of the result is a different directory than at the detection",
        ));
    }
    let volume = volume::volume_at(&path)
        .map(|mounted| mounted.identity)
        .map_err(|_| ScanRootError::VolumeIdentity)?;
    Ok(ScanRoot {
        root_id: root_id_of(&result.root, object, &volume).ok_or(ScanRootError::Identity)?,
        path: result.root.clone(),
        object,
        volume,
    })
}

/// Why a selection of members has no plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateSelectionError {
    /// A named path is not a member of a group of the result
    /// (`entry_not_in_result`).
    NotInResult(LosslessPath),
    /// The selection names each member of the group with this digest
    /// (`duplicate_selection_all_copies`).
    AllCopies(ContentDigest),
    /// No target or step identity can be made.
    Identity,
}

/// One target of a duplicate plan and its kept copy, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeptView {
    /// The path of the target.
    pub path: LosslessPath,
    /// The path of the kept copy.
    pub kept_path: LosslessPath,
    /// The SHA-256 of the content of the group.
    pub digest: ContentDigest,
    /// The logical size of each member of the group.
    pub logical_bytes: Bytes,
}

/// The entries and the duplicate records of a selection.
#[derive(Debug, Clone)]
pub struct DuplicateEntries {
    /// The entries of the plan, in the sequence of the result.
    pub entries: Vec<CleanupEntry>,
    /// One duplicate record for each entry.
    pub targets: Vec<DuplicateTarget>,
    /// The targets with their kept copies, for display.
    pub kept: Vec<KeptView>,
    /// The named members that are not usable now.
    pub stale: Vec<StaleEntry>,
}

/// The inputs of [`select_duplicates`].
#[derive(Debug, Clone, Copy)]
pub struct DuplicateSelectionInputs<'a> {
    /// The cleanup root of the result ([`result_root`]).
    pub root: &'a ScanRoot,
    /// The text from which the target and step identities are made.
    pub plan_text: &'a str,
    /// The home directory, with no symbolic link.
    pub home: Option<&'a Path>,
    /// The state directory of Svalnir, with no symbolic link.
    pub state_directory: Option<&'a Path>,
    /// The members that the user named, as paths of the result.
    pub named: &'a BTreeSet<LosslessPath>,
}

/// Whether `member` of `group` has the facts of the detection now: the
/// same object, a regular file with one link, the same size, and the same
/// modification and status change times. `Err` is the reason of a stale
/// entry.
fn usable(group: &DuplicateGroup, member: &DuplicateMember) -> Result<Stamp, &'static str> {
    match stamp_at(&member.path.to_path_buf()) {
        Ok(stamp) if stamp.object != member.object => Err("changed_since_detection"),
        Ok(stamp) if stamp.links != 1 => Err("hard_linked"),
        Ok(stamp)
            if stamp.size != group.logical_bytes.get()
                || stamp.modified != member.modified
                || stamp.changed != member.changed =>
        {
            Err("changed_since_detection")
        }
        Ok(stamp) => Ok(stamp),
        Err(ReadProblem::Absent) => Err("absent"),
        Err(ReadProblem::NotRegular | ReadProblem::Changed) => Err("changed_since_detection"),
        Err(_) => Err("not_readable"),
    }
}

/// The entry relative to the root, whose path with a last `/` is `prefix`.
fn relative_entry(path: &LosslessPath, prefix: &[u8]) -> Option<LosslessPath> {
    path.as_bytes()
        .strip_prefix(prefix)
        .filter(|relative| !relative.is_empty())
        .and_then(|relative| LosslessPath::from_bytes(relative.to_vec()).ok())
}

/// Makes the entries of a plan from the members of `result` that
/// `inputs.named` names, each with its kept copy.
///
/// # Errors
///
/// Returns a [`DuplicateSelectionError`] when a named path is not a member,
/// when the selection names each member of a group, or when no identity can
/// be made. Nothing is planned then.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the groups makes the entry, the record, and the view of each target"
)]
pub fn select_duplicates(
    result: &DuplicateResult,
    inputs: &DuplicateSelectionInputs<'_>,
) -> Result<DuplicateEntries, DuplicateSelectionError> {
    for path in inputs.named {
        if result.member(path).is_none() {
            return Err(DuplicateSelectionError::NotInResult(path.clone()));
        }
    }
    for group in &result.groups {
        let all_named: bool = group
            .members
            .iter()
            .all(|member| inputs.named.contains(&member.path));
        if all_named {
            return Err(DuplicateSelectionError::AllCopies(group.digest.clone()));
        }
    }
    let locations: ProtectedLocations = ProtectedLocations::from_resolved(
        inputs.home.map(Path::to_path_buf),
        inputs.state_directory.map(Path::to_path_buf),
    );
    let mut prefix: Vec<u8> = inputs.root.path.as_bytes().to_vec();
    if prefix.last() != Some(&b'/') {
        prefix.push(b'/');
    }
    let mut selection = DuplicateEntries {
        entries: Vec::new(),
        targets: Vec::new(),
        kept: Vec::new(),
        stale: Vec::new(),
    };
    let mut index: usize = 0;
    for group in &result.groups {
        if !group
            .members
            .iter()
            .any(|member| inputs.named.contains(&member.path))
        {
            continue;
        }
        let kept: Option<&DuplicateMember> = group
            .members
            .iter()
            .filter(|member| !inputs.named.contains(&member.path))
            // A copy in a Trash is never the copy that stays.
            .filter(|member| !crate::duplicates::in_trash(&member.path.to_path_buf()))
            .find(|member| usable(group, member).is_ok());
        for member in group
            .members
            .iter()
            .filter(|member| inputs.named.contains(&member.path))
        {
            let mut stale = |reason: &'static str| {
                selection.stale.push(StaleEntry {
                    path: member.path.clone(),
                    reason,
                });
            };
            let stamp: Stamp = match usable(group, member) {
                Ok(stamp) => stamp,
                Err(reason) => {
                    stale(reason);
                    continue;
                }
            };
            let Some(kept) = kept else {
                stale("no_kept_copy");
                continue;
            };
            let Some(relative) = relative_entry(&member.path, &prefix) else {
                stale("outside_scan_root");
                continue;
            };
            let number: usize = index;
            index = index.saturating_add(1);
            let identity = |kind: char| format!("{}-{kind}{number:04}", inputs.plan_text);
            let target_id: TargetId =
                TargetId::new(identity('t')).map_err(|_| DuplicateSelectionError::Identity)?;
            let path: PathBuf = member.path.to_path_buf();
            let allocated: Bytes = Bytes::new(stamp.allocated);
            selection.entries.push(CleanupEntry {
                target_id: target_id.clone(),
                step_id: StepId::new(identity('s'))
                    .map_err(|_| DuplicateSelectionError::Identity)?,
                path: member.path.clone(),
                root_id: inputs.root.root_id.clone(),
                root_path: inputs.root.path.clone(),
                root_object: inputs.root.object,
                relative_entry: relative,
                volume_id: inputs.root.volume.volume_id.clone(),
                mount_id: inputs.root.volume.mount_id.clone(),
                object_type: FileObjectType::RegularFile,
                owner: Some(Uid::new(stamp.owner)),
                object: Some(stamp.object),
                link_count: Some(EntryCount::new(stamp.links)),
                charge: Some(WorkCharge::new(
                    group.logical_bytes.max(allocated),
                    EntryCount::new(1),
                )),
                estimate: SizeEstimate {
                    logical_bytes: Some(group.logical_bytes),
                    allocated_bytes: Some(allocated),
                    // A move to Trash reclaims nothing.
                    estimated_reclaimable_bytes: None,
                },
                hard_protection: locations.of_entry(&path),
                resolved_paths: crate::protection::resolved_forms(&path),
                rule: None,
                repositories: Vec::new(),
            });
            selection.targets.push(DuplicateTarget {
                target_id,
                content: group.digest.clone(),
                logical_bytes: group.logical_bytes,
                kept: KeptCopy {
                    path: kept.path.clone(),
                    object: kept.object,
                },
            });
            selection.kept.push(KeptView {
                path: member.path.clone(),
                kept_path: kept.path.clone(),
                digest: group.digest.clone(),
                logical_bytes: group.logical_bytes,
            });
        }
    }
    Ok(selection)
}
