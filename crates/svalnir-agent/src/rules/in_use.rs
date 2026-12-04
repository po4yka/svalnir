//! The use check of a file rule: whether a running process of the user
//! uses a unit now.
//!
//! Owning specification: `docs/CLEANUP_RULES.md` section 6, "Use by a
//! running process". The inventory comes from
//! [`crate::platform::process::collect_path_uses`]; this module gives the
//! scopes of the inventory and the result for each unit.
//!
//! Two paths are compared by component, with no difference of ASCII case:
//! a difference of case thus gives a use, the safe result on a volume that
//! is case-sensitive. A unit has these forms: the path as the discovery
//! found it, the path with its symbolic links resolved, and the form of
//! each one below `/System/Volumes/Data`. The kernel gives the resolved
//! path of a vnode, and it can give either form of the data volume.
//!
//! A path does not show a use through a hard link: a process can open or
//! map a file through a name outside the unit while another name of the
//! same object is in the unit, and the removal of the unit then removes a
//! name of a file in use. The inventory thus also has the identity (the
//! device and the inode) of each open or mapped object with more than one
//! link whose path is outside the scope. When one of them is on the device
//! of a unit, [`uses_of`] reads the entries of the unit, within the bounds
//! of [`MAX_LINK_CHECK_ENTRIES`] and [`MAX_LINK_CHECK_DURATION`], and an
//! entry with that identity is a use.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirEntryExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber};
use svalnir_core::process::Uid;

use crate::platform::process::{
    InventoryGap, PathInventory, PathUseKind, ProcessSource, UseLimits, collect_path_uses,
};

/// The largest number of use records of one unit. The count of the other
/// records is in [`UnitUse::InUse::omitted`].
pub const MAX_USE_RECORDS: usize = 16;

/// The largest number of entries of one unit that the comparison of the
/// identities of linked objects reads. A unit with more is `Unknown`.
pub const MAX_LINK_CHECK_ENTRIES: usize = 1 << 20;

/// The longest time of the comparison of the identities of linked objects
/// with the entries of one unit. A unit whose reading takes longer is
/// `Unknown`.
pub const MAX_LINK_CHECK_DURATION: Duration = Duration::from_secs(10);

/// The reason of an `Unknown` result when the entries of a unit could not
/// all be compared with the identities of the linked objects.
pub const LINK_CHECK_INCOMPLETE: &str = "hard_link_check_incomplete";

/// The prefix of the data volume of macOS.
const DATA_VOLUME: &str = "/System/Volumes/Data";

/// One path and its other forms, for a comparison by component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitScope {
    /// The path as the caller gave it.
    path: PathBuf,
    /// Each form, as its normal components.
    forms: Vec<Vec<Vec<u8>>>,
}

/// The normal components of an absolute path, or `None` for a path that is
/// not absolute or that has `.` or `..`.
fn components(path: &Path) -> Option<Vec<Vec<u8>>> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut iterator = path.components();
    if iterator.next() != Some(Component::RootDir) {
        return None;
    }
    for component in iterator {
        match component {
            Component::Normal(name) => parts.push(name.as_bytes().to_vec()),
            _ => return None,
        }
    }
    Some(parts)
}

/// The form of `path` below `/System/Volumes/Data`, and the form below
/// `/` of a path below it.
fn data_volume_form(path: &Path) -> Option<PathBuf> {
    match path.strip_prefix(DATA_VOLUME) {
        Ok(rest) => Some(Path::new("/").join(rest)),
        Err(_) => path
            .strip_prefix("/")
            .ok()
            .map(|rest| Path::new(DATA_VOLUME).join(rest)),
    }
}

impl UnitScope {
    /// The scope of the unit at `path`. The resolution of the symbolic
    /// links reads the filesystem; a path that cannot be resolved has its
    /// given form and its data-volume form only.
    #[must_use]
    pub fn new(path: &Path) -> Self {
        let mut texts: Vec<PathBuf> = vec![path.to_path_buf()];
        if let Ok(resolved) = std::fs::canonicalize(path) {
            texts.push(resolved);
        }
        let others: Vec<PathBuf> = texts
            .iter()
            .filter_map(|text| data_volume_form(text))
            .collect();
        texts.extend(others);
        let mut forms: Vec<Vec<Vec<u8>>> = Vec::new();
        for text in &texts {
            if let Some(parts) = components(text)
                && !forms.contains(&parts)
            {
                forms.push(parts);
            }
        }
        Self {
            path: path.to_path_buf(),
            forms,
        }
    }

    /// The path as the caller gave it.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The part of `path` below the unit, when `path` is the unit or is
    /// below it in one form. An empty path is the unit itself.
    #[must_use]
    pub fn relative(&self, path: &Path) -> Option<PathBuf> {
        let parts: Vec<Vec<u8>> = components(path)?;
        self.forms.iter().find_map(|form| {
            let head = parts.get(..form.len())?;
            let same: bool = head.iter().zip(form).all(|(found, expected)| {
                // A name with a non-ASCII byte can be the same entry in
                // another case or normalization form: a possible use.
                found.eq_ignore_ascii_case(expected) || !found.is_ascii() || !expected.is_ascii()
            });
            same.then(|| {
                parts
                    .get(form.len()..)
                    .unwrap_or_default()
                    .iter()
                    .map(|part| OsStr::from_bytes(part))
                    .collect::<PathBuf>()
            })
        })
    }

    /// Whether `path` is the unit or is below it.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.relative(path).is_some()
    }
}

/// One use of a unit by one process. The record has no part of the command
/// line beyond the path relative to the unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UseRecord {
    /// The process ID at the time of the inventory.
    pub pid: i32,
    /// The file name of the executable.
    pub name: String,
    /// The kind of use.
    pub kind: PathUseKind,
    /// The path relative to the unit. Empty for the unit itself. For an
    /// argument, only the first component of that path. For a use through
    /// a hard link outside the unit, the name of the object in the unit.
    pub relative: PathBuf,
}

/// The result of the use check for one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnitUse {
    /// A complete inventory has no use of the unit.
    NotInUse,
    /// A process of the user uses the unit.
    InUse {
        /// The first uses, at most [`MAX_USE_RECORDS`].
        uses: Vec<UseRecord>,
        /// The number of other uses.
        omitted: u64,
    },
    /// The inventory has no use of the unit, and it does not show that no
    /// process uses it.
    Unknown {
        /// The stable name of the cause: the gap of the inventory, or
        /// `process_not_readable` when only some processes are unknown.
        reason: &'static str,
        /// The processes of the user whose uses are not known, at most
        /// [`MAX_UNKNOWN_PROCESSES`](crate::platform::process::MAX_UNKNOWN_PROCESSES).
        processes: Vec<UnknownRecord>,
        /// The number of unknown processes that are not in `processes`.
        omitted: u64,
    },
}

/// One process of the user whose uses are not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnknownRecord {
    /// The process ID at the time of the inventory.
    pub pid: i32,
    /// The file name of the executable, or empty when it is not known.
    pub name: String,
    /// The stable name of the failed query or of the bound.
    pub reason: &'static str,
}

impl UnitUse {
    /// The stable reason that refuses the unit, or `None` when the check
    /// permits it.
    #[must_use]
    pub const fn refusal(&self) -> Option<&'static str> {
        match self {
            Self::NotInUse => None,
            Self::InUse { .. } => Some("unit_in_use"),
            Self::Unknown { .. } => Some("unit_use_unknown"),
        }
    }
}

/// Whether `path` is in one of `scopes`.
#[must_use]
pub fn in_scopes(scopes: &[UnitScope], path: &Path) -> bool {
    scopes.iter().any(|scope| scope.contains(path))
}

/// The inventory of the processes of `principal` from `source`, with the
/// paths in `scopes` only, under the default bounds.
pub fn inventory_of<S: ProcessSource + ?Sized>(
    source: &S,
    principal: Uid,
    scopes: &[UnitScope],
) -> PathInventory {
    if scopes.is_empty() {
        // An inventory with no scope keeps nothing, and it shows nothing.
        return PathInventory::incomplete(InventoryGap::ProcessListEmpty, None);
    }
    collect_path_uses(
        source,
        principal,
        &|path: &Path| in_scopes(scopes, path),
        UseLimits::default(),
    )
}

/// The use of the unit of `scope` in `inventory`: a path in the unit, or,
/// when no path is, an entry of the unit with the identity of an open or
/// mapped object with more than one link of the inventory (a hard link
/// whose other name the process used). The comparison by identity reads
/// the entries of the unit, within [`MAX_LINK_CHECK_ENTRIES`] and
/// [`MAX_LINK_CHECK_DURATION`]; a reading that does not finish makes the
/// unit `Unknown` with [`LINK_CHECK_INCOMPLETE`].
#[must_use]
pub fn uses_of(inventory: &PathInventory, scope: &UnitScope) -> UnitUse {
    if scope.forms.is_empty() {
        // A unit with no absolute form matches no path, so no inventory
        // shows that it is not used.
        return UnitUse::Unknown {
            reason: "unit_path_not_absolute",
            processes: Vec::new(),
            omitted: 0,
        };
    }
    uses_with_limits(
        inventory,
        scope,
        LinkCheckLimits {
            max_entries: MAX_LINK_CHECK_ENTRIES,
            max_duration: MAX_LINK_CHECK_DURATION,
        },
    )
}

/// [`uses_of`] with the bounds of the comparison of the linked objects.
fn uses_with_limits(
    inventory: &PathInventory,
    scope: &UnitScope,
    limits: LinkCheckLimits,
) -> UnitUse {
    let mut found: Vec<UseRecord> = Vec::new();
    for process in &inventory.processes {
        for path_use in &process.uses {
            let Some(mut relative) = scope.relative(&path_use.path) else {
                continue;
            };
            if path_use.kind == PathUseKind::Argument {
                // An argument keeps only the first component below the
                // unit; the rest of the argument text is not kept.
                relative = relative.components().take(1).collect();
            }
            found.push(UseRecord {
                pid: process.pid.get(),
                name: process.name.clone(),
                kind: path_use.kind,
                relative,
            });
        }
    }
    // A use through a hard link, compared by identity only when no path
    // shows a use, so that a unit in use by path is not read.
    let mut link_check: Option<&'static str> = None;
    if found.is_empty()
        && inventory
            .processes
            .iter()
            .any(|process| !process.linked.is_empty())
    {
        match linked_uses(inventory, scope.path(), limits) {
            Ok(linked) => found = linked,
            Err(reason) => link_check = Some(reason),
        }
    }
    if !found.is_empty() {
        let omitted: u64 =
            u64::try_from(found.len().saturating_sub(MAX_USE_RECORDS)).unwrap_or(u64::MAX);
        found.truncate(MAX_USE_RECORDS);
        return UnitUse::InUse {
            uses: found,
            omitted,
        };
    }
    let processes: Vec<UnknownRecord> = inventory
        .unknown
        .iter()
        .map(|process| UnknownRecord {
            pid: process.pid.get(),
            name: process.name.clone(),
            reason: process.reason.as_str(),
        })
        .collect();
    let omitted: u64 = inventory.unknown_omitted;
    match (inventory.gap, link_check) {
        (Some(gap), _) => UnitUse::Unknown {
            reason: gap.as_str(),
            processes,
            omitted,
        },
        // An entry of the unit was not compared with the linked objects.
        (None, Some(reason)) => UnitUse::Unknown {
            reason,
            processes,
            omitted,
        },
        // An unknown process can use each unit.
        (None, None) if !processes.is_empty() || omitted > 0 => UnitUse::Unknown {
            reason: "process_not_readable",
            processes,
            omitted,
        },
        (None, None) => UnitUse::NotInUse,
    }
}

/// The bounds of the reading of the entries of one unit.
#[derive(Debug, Clone, Copy)]
struct LinkCheckLimits {
    max_entries: usize,
    max_duration: Duration,
}

/// The device number of a measurement, or `None` when it does not fit.
fn device_of(metadata: &std::fs::Metadata) -> Option<DeviceNumber> {
    i32::try_from(metadata.dev()).ok().map(DeviceNumber::new)
}

/// The uses of the unit at `unit` through a hard link: each entry of the
/// unit that is not a directory and that has the identity of a linked
/// object of `inventory` on the device of the unit.
///
/// The reading starts at the unit with no symbolic link followed, stays on
/// the device of the unit, and compares the inode number of each directory
/// entry (`d_ino`, which APFS and HFS Plus give as the file identity) with
/// the linked objects; an entry whose number matches is measured with
/// `lstat` and is a use when its device and inode are those of the object.
/// A directory on another device is a mount point and is not read: the
/// filesystem executor removes no entry below it. An absent unit has no
/// use.
///
/// # Errors
///
/// Returns [`LINK_CHECK_INCOMPLETE`] when a directory of the unit cannot be
/// read, an entry cannot be measured, or a bound is reached: an entry that
/// was not compared can be a name of an object in use.
fn linked_uses(
    inventory: &PathInventory,
    unit: &Path,
    limits: LinkCheckLimits,
) -> Result<Vec<UseRecord>, &'static str> {
    let incomplete = |_: std::io::Error| LINK_CHECK_INCOMPLETE;
    let root: std::fs::Metadata = match std::fs::symlink_metadata(unit) {
        Ok(root) => root,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(incomplete(error)),
    };
    let device: DeviceNumber = device_of(&root).ok_or(LINK_CHECK_INCOMPLETE)?;
    // The processes that use each linked object on the device of the unit.
    let mut wanted: HashMap<InodeNumber, Vec<(i32, &str, PathUseKind)>> = HashMap::new();
    for process in &inventory.processes {
        for linked in &process.linked {
            if linked.object.device == device {
                wanted.entry(linked.object.inode).or_default().push((
                    process.pid.get(),
                    process.name.as_str(),
                    linked.kind,
                ));
            }
        }
    }
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut found: Vec<UseRecord> = Vec::new();
    let mut matched = |relative: &Path, object: FileObjectEvidence| {
        if object.device != device {
            return;
        }
        if let Some(users) = wanted.get(&object.inode) {
            for (pid, name, kind) in users {
                found.push(UseRecord {
                    pid: *pid,
                    name: (*name).to_owned(),
                    kind: *kind,
                    relative: relative.to_path_buf(),
                });
            }
        }
    };
    if !root.is_dir() {
        // A unit of one file: its own identity.
        matched(
            Path::new(""),
            FileObjectEvidence {
                device,
                inode: InodeNumber::new(root.ino()),
            },
        );
        return Ok(found);
    }
    let started: Instant = Instant::now();
    let mut entries: usize = 0;
    let mut pending: Vec<PathBuf> = vec![PathBuf::new()];
    let mut seen: HashSet<u64> = HashSet::from([root.ino()]);
    while let Some(relative) = pending.pop() {
        let directory: PathBuf = unit.join(&relative);
        for entry in std::fs::read_dir(&directory).map_err(incomplete)? {
            let entry: std::fs::DirEntry = entry.map_err(incomplete)?;
            entries = entries.saturating_add(1);
            if entries > limits.max_entries || started.elapsed() > limits.max_duration {
                return Err(LINK_CHECK_INCOMPLETE);
            }
            let name: PathBuf = relative.join(entry.file_name());
            let kind: std::fs::FileType = entry.file_type().map_err(incomplete)?;
            if kind.is_dir() {
                let metadata: std::fs::Metadata =
                    std::fs::symlink_metadata(unit.join(&name)).map_err(incomplete)?;
                // A directory on another device is a mount point; a
                // directory seen before is not read again.
                if metadata.is_dir()
                    && device_of(&metadata) == Some(device)
                    && seen.insert(metadata.ino())
                {
                    pending.push(name);
                }
                continue;
            }
            if !wanted.contains_key(&InodeNumber::new(entry.ino())) {
                continue;
            }
            let metadata: std::fs::Metadata =
                std::fs::symlink_metadata(unit.join(&name)).map_err(incomplete)?;
            if metadata.is_dir() {
                continue;
            }
            let Some(entry_device) = device_of(&metadata) else {
                return Err(LINK_CHECK_INCOMPLETE);
            };
            matched(
                &name,
                FileObjectEvidence {
                    device: entry_device,
                    inode: InodeNumber::new(metadata.ino()),
                },
            );
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber};
    use svalnir_core::process::Pid;

    use super::{
        LINK_CHECK_INCOMPLETE, LinkCheckLimits, UnitScope, UnitUse, uses_of, uses_with_limits,
    };
    use crate::platform::process::{
        InventoryGap, LinkedObjectUse, PathInventory, PathUseKind, ProcessPathUse, ProcessUses,
        UnknownProcess,
    };

    /// The identity of the object at `path`, with no symbolic link
    /// followed at its end.
    fn identity(path: &Path) -> FileObjectEvidence {
        let metadata = fs::symlink_metadata(path).unwrap();
        FileObjectEvidence {
            device: DeviceNumber::new(i32::try_from(metadata.dev()).unwrap()),
            inode: InodeNumber::new(metadata.ino()),
        }
    }

    /// An inventory with one process that uses `object` through a name
    /// outside the scope of the check, as the collector records an open or
    /// mapped vnode with more than one link.
    fn linked_inventory(kind: PathUseKind, object: FileObjectEvidence) -> PathInventory {
        PathInventory {
            processes: vec![ProcessUses {
                pid: Pid::new(42).unwrap(),
                name: "node".to_owned(),
                uses: Vec::new(),
                linked: vec![LinkedObjectUse { kind, object }],
            }],
            ..PathInventory::default()
        }
    }

    /// A unit `app/node_modules` with the file `pkg/index.js`, which is a
    /// hard link of `store/blob` outside the unit, as in a pnpm project.
    /// Gives the temporary directory, the unit, and the name outside it.
    fn linked_unit() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let store: PathBuf = directory.path().join("store");
        fs::create_dir(&store).unwrap();
        let unit: PathBuf = directory.path().join("app/node_modules");
        fs::create_dir_all(unit.join("pkg/lib")).unwrap();
        fs::write(unit.join("pkg/lib/other.js"), b"other").unwrap();
        let outside: PathBuf = store.join("blob");
        fs::write(&outside, b"module.exports = 1;").unwrap();
        fs::hard_link(&outside, unit.join("pkg/index.js")).unwrap();
        (directory, unit, outside)
    }

    #[test]
    fn a_file_of_the_unit_in_use_through_a_hard_link_outside_it_is_a_use() {
        let (directory, unit, outside) = linked_unit();
        let scope: UnitScope = UnitScope::new(&unit);
        // The process opened the file through the name in the store: no
        // path of the inventory is in the unit, and the identity is.
        for kind in [PathUseKind::OpenFile, PathUseKind::MappedFile] {
            let found = uses_of(&linked_inventory(kind, identity(&outside)), &scope);
            let UnitUse::InUse { uses, omitted } = &found else {
                panic!("{found:?}");
            };
            assert_eq!((uses.len(), *omitted), (1, 0));
            assert_eq!(uses[0].pid, 42);
            assert_eq!(uses[0].name, "node");
            assert_eq!(uses[0].kind, kind);
            assert_eq!(uses[0].relative, PathBuf::from("pkg/index.js"));
            assert_eq!(found.refusal(), Some("unit_in_use"));
        }
        // A unit of one file: the file itself.
        let file: UnitScope = UnitScope::new(&unit.join("pkg/index.js"));
        let found = uses_of(
            &linked_inventory(PathUseKind::OpenFile, identity(&outside)),
            &file,
        );
        let UnitUse::InUse { uses, .. } = &found else {
            panic!("{found:?}");
        };
        assert_eq!(uses[0].relative, PathBuf::new());
        // An object with two names, both outside the unit, is no use.
        let other: PathBuf = directory.path().join("store/other");
        fs::write(&other, b"other").unwrap();
        fs::hard_link(&other, directory.path().join("store/other-2")).unwrap();
        assert_eq!(
            uses_of(
                &linked_inventory(PathUseKind::MappedFile, identity(&other)),
                &scope
            ),
            UnitUse::NotInUse
        );
        // The same inode number on another device is another object.
        let mut foreign: FileObjectEvidence = identity(&outside);
        foreign.device = DeviceNumber::new(foreign.device.get().wrapping_add(1));
        assert_eq!(
            uses_of(&linked_inventory(PathUseKind::OpenFile, foreign), &scope),
            UnitUse::NotInUse
        );
        // A unit that is absent has no name of the object.
        let absent: UnitScope = UnitScope::new(&directory.path().join("absent"));
        assert_eq!(
            uses_of(
                &linked_inventory(PathUseKind::OpenFile, identity(&outside)),
                &absent
            ),
            UnitUse::NotInUse
        );
    }

    #[test]
    fn a_unit_whose_entries_are_not_all_compared_with_the_linked_objects_is_unknown() {
        let (directory, unit, _outside) = linked_unit();
        let scope: UnitScope = UnitScope::new(&unit);
        // An object with no name in the unit: only a complete reading of
        // the unit shows that.
        let other: PathBuf = directory.path().join("store/other");
        fs::write(&other, b"other").unwrap();
        fs::hard_link(&other, directory.path().join("store/other-2")).unwrap();
        let inventory: PathInventory = linked_inventory(PathUseKind::OpenFile, identity(&other));
        let bounded = LinkCheckLimits {
            max_entries: 2,
            max_duration: Duration::from_secs(60),
        };
        let found = uses_with_limits(&inventory, &scope, bounded);
        assert!(
            matches!(
                found,
                UnitUse::Unknown {
                    reason: LINK_CHECK_INCOMPLETE,
                    ..
                }
            ),
            "{found:?}"
        );
        assert_eq!(found.refusal(), Some("unit_use_unknown"));
        // With room for each entry, the reading shows no use.
        let room = LinkCheckLimits {
            max_entries: 16,
            max_duration: Duration::from_secs(60),
        };
        assert_eq!(
            uses_with_limits(&inventory, &scope, room),
            UnitUse::NotInUse
        );
        // An inventory that did not keep each linked object is not
        // complete for any unit.
        let mut truncated: PathInventory = inventory;
        truncated.gap = Some(InventoryGap::LinkedObjectsTruncated);
        assert!(matches!(
            uses_of(&truncated, &scope),
            UnitUse::Unknown {
                reason: "linked_objects_truncated",
                ..
            }
        ));
    }

    fn inventory(kind: PathUseKind, path: &str) -> PathInventory {
        PathInventory {
            processes: vec![ProcessUses {
                pid: Pid::new(42).unwrap(),
                name: "node".to_owned(),
                uses: vec![ProcessPathUse {
                    kind,
                    path: PathBuf::from(path),
                }],
                linked: Vec::new(),
            }],
            ..PathInventory::default()
        }
    }

    #[test]
    fn containment_is_by_component_with_no_ascii_case_and_both_volume_forms() {
        let scope: UnitScope = UnitScope::new(Path::new("/Users/u/app/node_modules"));
        assert_eq!(
            scope.relative(Path::new("/Users/u/app/node_modules/a/b.js")),
            Some(PathBuf::from("a/b.js"))
        );
        assert_eq!(
            scope.relative(Path::new("/Users/u/app/node_modules")),
            Some(PathBuf::new())
        );
        // A sibling with the same prefix of text is not in the unit.
        assert!(!scope.contains(Path::new("/Users/u/app/node_modules2/a")));
        assert!(!scope.contains(Path::new("/Users/u/app")));
        // A difference of case is a use: the safe result.
        assert!(scope.contains(Path::new("/users/U/App/Node_Modules/x")));
        // The kernel can give the path below the data volume.
        assert_eq!(
            scope.relative(Path::new("/System/Volumes/Data/Users/u/app/node_modules/x")),
            Some(PathBuf::from("x"))
        );
        // A relative path from a source is in no unit.
        assert!(!scope.contains(Path::new("node_modules/x")));
    }

    #[test]
    fn a_name_in_another_normalization_form_is_a_possible_use() {
        let scope: UnitScope = UnitScope::new(Path::new("/Users/u/Caf\u{e9}"));
        assert_eq!(
            scope.relative(Path::new("/Users/u/Cafe\u{301}/a")),
            Some(PathBuf::from("a"))
        );
        assert!(scope.contains(Path::new("/Users/u/CAF\u{c9}")));
        assert!(!scope.contains(Path::new("/Users/v/Caf\u{e9}")));
        let found = uses_of(
            &inventory(PathUseKind::Argument, "/Users/u/Cafe\u{301}/a"),
            &scope,
        );
        assert!(matches!(found, UnitUse::InUse { .. }));
    }

    #[test]
    fn a_unit_path_with_a_symbolic_link_matches_its_resolved_form() {
        let directory = tempfile::tempdir().unwrap();
        let real: PathBuf = directory.path().join("real");
        fs::create_dir(&real).unwrap();
        let link: PathBuf = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let scope: UnitScope = UnitScope::new(&link);
        let resolved: PathBuf = fs::canonicalize(&real).unwrap().join("f");
        assert_eq!(scope.relative(&resolved), Some(PathBuf::from("f")));
    }

    #[test]
    fn the_result_names_the_use_and_fails_closed_for_unknown_processes() {
        let scope: UnitScope = UnitScope::new(Path::new("/p/node_modules"));
        let found = uses_of(
            &inventory(PathUseKind::Argument, "/p/node_modules/.bin/vite"),
            &scope,
        );
        let UnitUse::InUse { uses, omitted } = &found else {
            panic!("{found:?}");
        };
        assert_eq!((uses.len(), *omitted), (1, 0));
        assert_eq!(uses[0].pid, 42);
        assert_eq!(uses[0].name, "node");
        assert_eq!(uses[0].kind, PathUseKind::Argument);
        assert_eq!(uses[0].relative, PathBuf::from(".bin"));
        assert_eq!(found.refusal(), Some("unit_in_use"));
        // A use elsewhere and a complete inventory: not in use.
        let other = inventory(PathUseKind::OpenFile, "/q/file");
        assert_eq!(uses_of(&other, &scope), UnitUse::NotInUse);
        assert_eq!(UnitUse::NotInUse.refusal(), None);
        // An unknown process can use each unit; the result names it.
        let mut unknown = other.clone();
        unknown.unknown.push(UnknownProcess {
            pid: Pid::new(7).unwrap(),
            name: "dmd".to_owned(),
            reason: InventoryGap::ProcessQueryDenied,
        });
        let result = uses_of(&unknown, &scope);
        let UnitUse::Unknown {
            reason, processes, ..
        } = &result
        else {
            panic!("{result:?}");
        };
        assert_eq!(*reason, "process_not_readable");
        assert_eq!(processes[0].name, "dmd");
        assert_eq!(processes[0].reason, "process_query_denied");
        assert_eq!(result.refusal(), Some("unit_use_unknown"));
        // A gap of the inventory gives its name.
        let mut gap = other;
        gap.gap = Some(InventoryGap::ProcessListUnavailable);
        assert!(matches!(
            uses_of(&gap, &scope),
            UnitUse::Unknown {
                reason: "process_list_unavailable",
                ..
            }
        ));
    }
}
