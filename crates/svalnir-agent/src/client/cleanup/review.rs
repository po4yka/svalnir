use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::trash::{recorded_paths, repository_refusals};
use crate::rules::{
    DiscoveryEnvironment,
    in_use::{UnitScope, uses_of},
};
use crate::scan::{
    CancellationToken, ConsentGate, DirectoryRecord, EntryKind, EntryRecord, FullDiskAccess,
    LargeDirectory, LargeFile, ScanCompletion, ScanLimits, ScanObserver, ScanRequest, ScanResult,
    WallScanClock, run_scan,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{EntryCount, Nanoseconds};
use svalnir_core::storage::FileKind;
use svalnir_core::time::WallTime;

const MAX_NAMES: usize = 10_000;

#[derive(Default)]
struct Listing {
    directories: BTreeMap<LosslessPath, Option<WallTime>>,
    folders: Vec<LargeDirectory>,
    files: Vec<LargeFile>,
    overflow: bool,
}

impl ScanObserver for Listing {
    fn entry_measured(&mut self, entry: &EntryRecord<'_>) {
        if entry.depth != 1
            || entry
                .path
                .file_name()
                .is_none_or(|name| name == ".DS_Store")
        {
            return;
        }
        if self.directories.len() + self.files.len() >= MAX_NAMES {
            self.overflow = true;
            return;
        }
        let Ok(path) = LosslessPath::from_path(entry.path) else {
            return;
        };
        if entry.kind == EntryKind::Directory {
            self.directories.insert(path, entry.modified);
        } else if entry.kind == EntryKind::File
            && entry.link_count == 1
            && let (Some(logical_bytes), Some(allocated_bytes)) =
                (entry.logical_bytes, entry.allocated_bytes)
        {
            self.files.push(LargeFile {
                kind: FileKind::from_name(path.as_bytes()),
                path,
                logical_bytes,
                allocated_bytes,
                link_count: EntryCount::new(1),
                object: entry.object,
                modified: entry.modified,
                accessed: None,
                label: None,
                entries: None,
            });
        }
    }
    fn directory_finished(&mut self, entry: &DirectoryRecord<'_>) {
        if entry.depth != 1 {
            return;
        }
        let Ok(path) = LosslessPath::from_path(entry.path) else {
            return;
        };
        if let Some(&modified) = self.directories.get(&path) {
            self.folders.push(LargeDirectory {
                path,
                logical_bytes: entry.logical_bytes,
                allocated_bytes: entry.allocated_bytes,
                entries: entry.entries,
                coverage: entry.coverage.clone(),
                object: entry.object,
                modified,
            });
        }
    }
}

pub fn trash_root(gate: &ConsentGate) -> Result<LosslessPath, &'static str> {
    if gate.full_disk_access != FullDiskAccess::Granted {
        return Err("consent_required");
    }
    let home = gate.home.to_path_buf();
    let root = home.join(".Trash");
    if !std::fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir())
        || !std::fs::canonicalize(&root).is_ok_and(|p| p == root)
    {
        return Err("trash_root_unavailable");
    }
    LosslessPath::from_path(&root).map_err(|_| "trash_root_unavailable")
}

pub fn list_trash(
    gate: &ConsentGate,
    scan_id: ScanId,
    cancel: &CancellationToken,
) -> Result<ScanResult, &'static str> {
    let request = ScanRequest {
        scan_id,
        root: trash_root(gate)?,
        limits: ScanLimits {
            max_entries: EntryCount::new(250_000),
            max_depth: 256,
            max_duration: Some(Nanoseconds::new(10_000_000_000)),
            max_largest_directories: 0,
            max_largest_files: 0,
            max_recognized_locations: 0,
            workers: 1,
            ..ScanLimits::default()
        },
        volume: None,
        categories: None,
        consent: Some(gate.clone()),
        deferred: Vec::new(),
    };
    let mut listing = Listing::default();
    let mut scan = run_scan(&request, cancel, &WallScanClock, &mut listing)
        .map_err(|_| "trash_scan_failed")?;
    if listing.overflow || scan.completion != ScanCompletion::Finished {
        return Err("trash_review_incomplete");
    }
    scan.largest_files = listing.files;
    scan.largest_directories = listing.folders;
    Ok(scan)
}

pub fn named_trash_entries(
    scan: &ScanResult,
    names: &[PathBuf],
) -> Result<BTreeSet<LosslessPath>, &'static str> {
    let listed: BTreeSet<_> = recorded_paths(scan).collect();
    let mut selected = BTreeSet::new();
    for name in names {
        if name.file_name() != Some(name.as_os_str()) || name == std::path::Path::new(".DS_Store") {
            return Err("invalid_trash_name");
        }
        let path = LosslessPath::from_path(&scan.root.to_path_buf().join(name))
            .map_err(|_| "invalid_trash_name")?;
        if !listed.contains(&path) {
            return Err("entry_not_in_trash_review");
        }
        selected.insert(path);
    }
    Ok(selected)
}

pub fn check_selection(
    named: &BTreeSet<LosslessPath>,
    principal: Uid,
    source: &dyn DiscoveryEnvironment,
) -> Result<(), &'static str> {
    if named.is_empty() {
        return Err("invalid_trash_name");
    }
    let scopes: Vec<_> = named
        .iter()
        .map(|path| UnitScope::new(&path.to_path_buf()))
        .collect();
    let inventory = source.path_uses(principal, &scopes);
    for scope in &scopes {
        if let Some(code) = uses_of(&inventory, scope).refusal() {
            return Err(code);
        }
    }
    if let Some(refusal) = repository_refusals(named.iter()).first() {
        return Err(refusal.code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::fixture::{FixtureEnvironment, FixtureUse};

    #[test]
    fn one_inventory_covers_the_full_selection_and_a_repository_blocks_it() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap();
        let file = home.join("one");
        let folder = home.join("two");
        std::fs::write(&file, b"keep").unwrap();
        std::fs::create_dir(&folder).unwrap();
        let named = BTreeSet::from([
            LosslessPath::from_path(&file).unwrap(),
            LosslessPath::from_path(&folder).unwrap(),
        ]);
        let source = FixtureEnvironment::days_later(0);
        let next = source.clone();
        source.before_next_use_check(move || {
            let changed = next.clone();
            next.before_next_use_check(move || changed.set_use(FixtureUse::Unknown));
        });
        let uid = crate::observe::current_uid();
        assert_eq!(check_selection(&named, uid, &source), Ok(()));
        assert_eq!(
            check_selection(&named, uid, &source),
            Err("unit_use_unknown")
        );
        source.set_use(FixtureUse::NotInUse);
        std::fs::create_dir(folder.join(".git")).unwrap();
        assert_eq!(
            check_selection(&named, uid, &source),
            Err("nested_repository")
        );
        assert!(file.is_file() && folder.join(".git").is_dir());
    }
}
