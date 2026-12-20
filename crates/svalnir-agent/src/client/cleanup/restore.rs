use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use svalnir_core::action::{
    ActionClass, Attribution, FileBinding, Journal, Plan, RestoreBinding, TargetBinding,
    TargetEffect,
};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::id::{OperationId, TargetId};
use svalnir_core::plan::{CleanupMode, PlanMode, PlanOutcome};
use svalnir_core::process::Uid;

#[derive(Debug)]
pub struct Transfer {
    target: TargetId,
    original: FileBinding,
}

pub fn transfers(
    journal: &impl Journal,
    operation: &OperationId,
    owner: Uid,
    root: &Path,
) -> Result<BTreeMap<LosslessPath, Transfer>, &'static str> {
    let unavailable = "trash_transfer_unavailable";
    let op = journal
        .operation(operation)
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
    if !op.state().is_settled() {
        return Err("trash_transfer_unsettled");
    }
    let plan = journal
        .plan(op.plan_id())
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
    if plan.digest() != op.plan_digest()
        || plan.principal.uid != owner
        || plan
            .steps
            .iter()
            .any(|s| s.action_class != ActionClass::MoveToTrash)
    {
        return Err(unavailable);
    }
    let mut entries = BTreeMap::new();
    for result in op.target_results() {
        if result.effect != TargetEffect::Trashed || result.attribution != Attribution::Established
        {
            continue;
        }
        let Some(item) = result.evidence.trash_item.as_ref() else {
            continue;
        };
        if item.to_path_buf().parent() != Some(root) {
            continue;
        }
        let Some(TargetBinding::File(original)) =
            plan.target(&result.target_id).map(|t| &t.binding)
        else {
            return Err(unavailable);
        };
        if entries
            .insert(
                item.clone(),
                Transfer {
                    target: result.target_id.clone(),
                    original: original.clone(),
                },
            )
            .is_some()
        {
            return Err(unavailable);
        }
    }
    if entries.is_empty() {
        return Err(unavailable);
    }
    Ok(entries)
}

fn object(path: &Path) -> Result<FileObjectEvidence, &'static str> {
    use svalnir_core::file::{DeviceNumber, InodeNumber};
    let invalid = "restore_parent_unavailable";
    let metadata = std::fs::symlink_metadata(path).map_err(|_| invalid)?;
    if !metadata.is_dir() || !std::fs::canonicalize(path).is_ok_and(|actual| actual == path) {
        return Err(invalid);
    }
    Ok(FileObjectEvidence {
        device: DeviceNumber::new(i32::try_from(metadata.dev()).map_err(|_| invalid)?),
        inode: InodeNumber::new(metadata.ino()),
    })
}

impl Transfer {
    fn binding(
        &self,
        op: &OperationId,
        source: &FileBinding,
    ) -> Result<RestoreBinding, &'static str> {
        let file = &self.original;
        if source.object.is_none()
            || source.object != file.object
            || source.object_type != file.object_type
            || source.owner != file.owner
            || source.volume_id != file.volume_id
        {
            return Err("trash_item_changed");
        }
        let root = file.root_path.to_path_buf();
        if object(&root)? != file.root_object {
            return Err("restore_root_changed");
        }
        let destination = root.join(file.relative_entry.to_path_buf());
        let parent = object(destination.parent().ok_or("restore_parent_unavailable")?)?;
        if parent.device != source.root_object.device {
            return Err("restore_volume_mismatch");
        }
        match std::fs::symlink_metadata(&destination) {
            Ok(_) => return Err("restore_destination_occupied"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("restore_destination_unavailable"),
        }
        Ok(RestoreBinding {
            operation: op.clone(),
            source_target: self.target.clone(),
            destination: LosslessPath::from_path(&destination)
                .map_err(|_| "restore_destination_unavailable")?,
            parent,
        })
    }
}

type Transfers = BTreeMap<LosslessPath, Transfer>;

fn evidence(
    items: &Transfers,
    op: &OperationId,
    file: &FileBinding,
) -> Result<RestoreBinding, &'static str> {
    let path = file
        .root_path
        .to_path_buf()
        .join(file.relative_entry.to_path_buf());
    let item = LosslessPath::from_path(&path).map_err(|_| "invalid_trash_name")?;
    items
        .get(&item)
        .ok_or("trash_transfer_unavailable")?
        .binding(op, file)
}

pub fn seal(
    outcome: &mut PlanOutcome,
    op: &OperationId,
    items: &Transfers,
) -> Result<(), &'static str> {
    let invalid = "restore_selection_unavailable";
    if !outcome.preview.omitted.is_empty() || outcome.mode != PlanMode::Cleanup(CleanupMode::Trash)
    {
        return Err(invalid);
    }
    let mut content = (**outcome.plan.as_ref().ok_or(invalid)?).clone();
    for target in &mut content.targets {
        let TargetBinding::File(file) = &mut target.binding else {
            return Err(invalid);
        };
        file.restore = Some(Box::new(evidence(items, op, file)?));
    }
    for step in &mut content.steps {
        step.action_class = ActionClass::RestoreFromTrash;
    }
    outcome.plan = Some(Plan::seal(content).map_err(|_| invalid)?);
    outcome.mode = PlanMode::Cleanup(CleanupMode::Restore);
    Ok(())
}

pub(crate) fn verify(journal: &impl Journal, plan: &Plan, home: &Path) -> Result<(), &'static str> {
    let Some(op) = plan
        .targets
        .first()
        .and_then(|target| match &target.binding {
            TargetBinding::File(f) => f.restore.as_ref().map(|r| &r.operation),
            _ => None,
        })
    else {
        return Err("invalid_restore_plan");
    };
    let root = home.join(".Trash");
    let items = transfers(journal, op, plan.principal.uid, &root)?;
    for target in &plan.targets {
        let TargetBinding::File(file) = &target.binding else {
            return Err("invalid_restore_plan");
        };
        if file.root_path.to_path_buf() != root
            || file.relative_entry.as_bytes().contains(&b'/')
            || file.restore.as_deref() != Some(&evidence(&items, op, file)?)
        {
            return Err("trash_transfer_changed");
        }
    }
    Ok(())
}
