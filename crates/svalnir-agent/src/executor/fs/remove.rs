//! Permanent removal of one revalidated target.
//!
//! A regular file or a symbolic link is removed with one `unlinkat` on the
//! open parent directory. A directory is removed in two passes:
//!
//! 1. The measurement reads the tree through descriptors and keeps the
//!    name, the device, the inode, and the type of each entry. It issues no
//!    mutation. A tree that does not fit the depth, entry, or descriptor
//!    bound, that has a mount point, a dataless directory or file, an entry of
//!    another owner than the target, or a type that is not supported, is
//!    refused as a whole: nothing is removed. A tree of an eviction with a
//!    Git marker (`.git`) or a Git directory (`HEAD`, `objects/`, and
//!    `refs/`) at any depth is refused in the same way, except a Git
//!    object that the plan admits: its path relative to the target and its
//!    identity, read from the open descriptor, are those of an
//!    `AdmittedRepository` of the binding. The executor runs no Git
//!    query.
//! 2. The removal goes bottom-up through the measured entries only. It
//!    compares each entry with its measurement immediately before the
//!    call, never follows a symbolic link, and never reads a directory
//!    again for its entries. An entry that appeared after the measurement
//!    is not removed, so its directory stays and the result is partial.
//!    For an eviction, the removal reads the names of each directory again
//!    immediately before it removes the entries of that directory: when a
//!    Git marker or a Git directory appeared there, it removes no further
//!    entry of the tree.
//!
//! The comparison and the `unlinkat` call are not one atomic step. An actor
//! that can write to the directory can replace an entry between them; the
//! call then removes the replacement of the same name in the same
//! directory, and the planned object stays at its new name. macOS has no
//! unlink that is conditional on the inode, so the executor cannot detect
//! this. Each successful unlink, of a file target, of an entry of a tree,
//! and of a directory, thus has the attribution `possible`, never
//! `established`: the name is absent, and that the call removed the planned
//! object is not established. The call cannot leave the directory, because
//! the call is relative to the open descriptor. The descriptor follows its directory: an actor
//! that moves an open directory of the tree, or a directory above it, to
//! another place makes the later calls act in that place. Each call still
//! acts only on a name whose object was compared with the measurement.
//!
//! The removal reads the stop signal between the entries of the tree: before
//! each directory below the target and after each [`STOP_CHECK_ENTRIES`]
//! entries. After a stop it issues no call. The entries that it removed
//! stay removed, and the target directory stays.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use svalnir_core::action::{AdmittedRepository, RepositoryKind, WorkCharge};
use svalnir_core::digest::{ContentDigest, ContentHasher};
use svalnir_core::file::{DeviceNumber, FileObjectEvidence, LosslessPath};
use svalnir_core::quantity::{Bytes, EntryCount};

use super::errors::{CallVerdict, Cause, code, mutation_verdict, read_cause};
use super::model::{ExecutorLimits, ProcessedWork, Stop, StopSignal};
use super::native::{self, DirStream, Kind, Metadata};
use super::resolve::{
    Checkpoint, HomeGuard, Injection, Located, Refusal, identity_of, is_absent, is_not_directory,
    push_name,
};
use crate::rules::nested_git;

const OWNER_ACCESS: u32 = 0o300;

/// The size in bytes of one `st_blocks` unit.
pub(super) const BLOCK_BYTES: u64 = 512;

/// The largest number of entries of a directory target that the removal
/// starts between two readings of the stop signal.
pub(super) const STOP_CHECK_ENTRIES: u32 = 256;

/// The result of one `unlinkat` call, after the observation of the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EntryOutcome {
    /// The name is absent after the call, or another object has it after
    /// a call that returned success. The attribution of each such result is
    /// `possible`: see the race in the module documentation.
    Removed {
        /// The error number of the call, when it returned one that does not
        /// establish the effect.
        errno: Option<i32>,
    },
    /// The call returned `ENOENT`: the entry was absent when it ran.
    Absent,
    /// The call had no effect.
    NoEffect {
        /// The error number of the call.
        errno: Option<i32>,
        /// The cause.
        cause: Cause,
    },
    /// The effect of the call is not established.
    Unknown {
        /// The error number of the call, when it returned one.
        errno: Option<i32>,
        /// The cause.
        cause: Cause,
    },
}

/// What the observation after a call found at the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Observed {
    /// No entry has the name.
    Gone,
    /// Another object has the name.
    Replaced,
    /// The object of the call has the name.
    Present,
    /// The observation failed.
    Unobserved,
}

/// Measures the name after a call, to observe the effect of the call.
pub(super) fn observe_entry(
    parent: BorrowedFd<'_>,
    name: &CStr,
    object: Option<FileObjectEvidence>,
    injection: &Injection,
    path: &[u8],
) -> Observed {
    match native::stat_at(parent, name) {
        Ok(measured) => {
            let measured: Metadata = injection.observe(path, measured);
            if object.is_some() && identity_of(&measured) == object {
                Observed::Present
            } else {
                Observed::Replaced
            }
        }
        Err(error) if is_absent(&error) => Observed::Gone,
        Err(_) => Observed::Unobserved,
    }
}

/// Reads the result of an `unlinkat` call and observes the entry. The call
/// is not repeated for any result.
///
/// [`EntryOutcome::Removed`] states that the call returned success, or an
/// error number that does not establish its effect, and that the planned
/// object does not have the name after it. It does not state that the
/// removed object was the object of the plan: see the race in the module
/// documentation.
pub(super) fn settle_unlink(
    result: &io::Result<()>,
    parent: BorrowedFd<'_>,
    name: &CStr,
    object: Option<FileObjectEvidence>,
    injection: &Injection,
    path: &[u8],
) -> EntryOutcome {
    let observed: Observed = observe_entry(parent, name, object, injection, path);
    let error: &io::Error = match result {
        Ok(()) => {
            return match observed {
                // No object has the name, another object has it (an actor
                // changed the name near the call), or the name cannot be
                // read. None of them establishes which object the call
                // removed.
                Observed::Gone | Observed::Replaced | Observed::Unobserved => {
                    EntryOutcome::Removed { errno: None }
                }
                // The call returned success and the same object has the
                // name, for example through a second link that another
                // actor moved in.
                Observed::Present => EntryOutcome::Unknown {
                    errno: None,
                    cause: Cause::outcome(code::OUTCOME_UNVERIFIED),
                },
            };
        }
        Err(error) => error,
    };
    let errno: Option<i32> = error.raw_os_error();
    match mutation_verdict(errno) {
        CallVerdict::Absent => EntryOutcome::Absent,
        CallVerdict::NoEffect(cause) => EntryOutcome::NoEffect { errno, cause },
        CallVerdict::Indeterminate(cause) => match observed {
            Observed::Gone => EntryOutcome::Removed { errno },
            // The same object at the name does not establish that the call
            // had no effect: another actor can link a file with a second
            // name back in. The result stays in the `outcome` family.
            Observed::Present | Observed::Replaced | Observed::Unobserved => {
                EntryOutcome::Unknown { errno, cause }
            }
        },
    }
}

fn add_bytes(sum: &mut Bytes, exact: &mut bool, value: Option<Bytes>) {
    match value.and_then(|value| sum.checked_add(value)) {
        Some(total) => *sum = total,
        None => *exact = false,
    }
}

fn add_entries(count: &mut EntryCount, exact: &mut bool, entries: u64) {
    match count.checked_add(EntryCount::new(entries)) {
        Some(total) => *count = total,
        None => *exact = false,
    }
}

/// Adds one removed entry to the work.
pub(super) fn count_removed(work: &mut ProcessedWork, metadata: &Metadata) {
    add_entries(&mut work.removed_entries, &mut work.exact, 1);
    let logical: Option<Bytes> = u64::try_from(metadata.size).ok().map(Bytes::new);
    let allocated: Option<Bytes> = u64::try_from(metadata.blocks)
        .ok()
        .and_then(|blocks| Bytes::new(blocks).checked_mul(BLOCK_BYTES));
    match metadata.kind {
        Kind::File => {
            add_bytes(&mut work.removed_logical_bytes, &mut work.exact, logical);
            if metadata.link_count > 1 {
                add_entries(&mut work.multiply_linked_entries, &mut work.exact, 1);
            } else {
                add_bytes(
                    &mut work.removed_allocated_bytes,
                    &mut work.exact,
                    allocated,
                );
            }
        }
        Kind::Symlink => {
            add_bytes(&mut work.removed_logical_bytes, &mut work.exact, logical);
            add_bytes(
                &mut work.removed_allocated_bytes,
                &mut work.exact,
                allocated,
            );
        }
        Kind::Directory | Kind::Other => {
            add_bytes(
                &mut work.removed_allocated_bytes,
                &mut work.exact,
                allocated,
            );
        }
    }
}

/// Removes a revalidated regular file or symbolic link with one
/// `unlinkat` on its open parent directory.
pub(super) fn remove_file(located: &Located, injection: &Injection) -> EntryOutcome {
    let result: io::Result<()> = native::unlink_at(located.parent.as_fd(), &located.name, false);
    settle_unlink(
        &result,
        located.parent.as_fd(),
        &located.name,
        Some(located.object),
        injection,
        &located.path,
    )
}

/// One measured entry of a directory target.
#[derive(Debug)]
struct Snapshot {
    name: CString,
    metadata: Metadata,
    /// The measured entries of a directory. Empty for each other type.
    children: Vec<Snapshot>,
}

impl Snapshot {
    fn leaf(located: &Located) -> Self {
        Self {
            name: located.name.clone(),
            metadata: located.metadata,
            children: Vec::new(),
        }
    }

    fn unchanged_since(&self, cutoff: (i64, i64)) -> bool {
        self.metadata.changed <= cutoff
            && self
                .children
                .iter()
                .all(|child| child.unchanged_since(cutoff))
    }

    fn digest(&self) -> ContentDigest {
        let mut hasher = ContentHasher::new();
        self.hash_into(&mut hasher);
        hasher.finish()
    }

    fn hash_into(&self, hasher: &mut ContentHasher) {
        hasher.update(self.name.as_bytes_with_nul());
        hasher.update(&[match self.metadata.kind {
            Kind::File => 1,
            Kind::Directory => 2,
            Kind::Symlink => 3,
            Kind::Other => 4,
        }]);
        hasher.update(&self.metadata.inode.to_le_bytes());
        hasher.update(&self.metadata.changed.0.to_le_bytes());
        hasher.update(&self.metadata.changed.1.to_le_bytes());
        hasher.update(&self.metadata.modified.0.to_le_bytes());
        hasher.update(&self.metadata.modified.1.to_le_bytes());
        hasher.update(&self.metadata.owner.to_le_bytes());
        hasher.update(&self.metadata.mode.to_le_bytes());
        hasher.update(&self.metadata.link_count.to_le_bytes());
        hasher.update(&self.metadata.size.to_le_bytes());
        hasher.update(&self.children.len().to_le_bytes());
        let mut sorted: Vec<&Self> = self.children.iter().collect();
        sorted.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        for child in sorted {
            child.hash_into(hasher);
        }
    }

    /// The number of entries of the subtree, this entry included.
    fn entries(&self) -> u64 {
        self.children
            .iter()
            .fold(1_u64, |sum, child| sum.saturating_add(child.entries()))
    }
}

/// How a directory target treats a regular file with more than one name
/// (a hard-linked file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TreeHardLinks {
    /// A target that is not an eviction. The removal of one name of such a
    /// file releases no storage, and the removal counts it apart.
    Permit,
    /// An eviction of a layout with the `refuse` policy: such a file
    /// refuses the tree before the first call.
    Refuse,
    /// An eviction of a layout with the `confined` policy
    /// (`docs/CLEANUP_RULES.md` section 6, "Hard links in a unit"): the
    /// tree is refused before the first call unless the measurement finds
    /// each name of each such file in the tree, as the link count of the
    /// file gives it.
    Confined,
    /// An eviction of a layout with the `shared` policy, of a manual plan:
    /// the measurement counts the names as for [`Self::Confined`] and does
    /// not refuse a name outside the tree. The removal removes the names in
    /// the tree only, so such a file stays through its other name.
    Shared,
}

impl TreeHardLinks {
    /// Whether the target is an eviction, which never removes a name of a
    /// file that has a name outside the tree.
    const fn is_eviction(self) -> bool {
        !matches!(self, Self::Permit)
    }
}

/// The names of the hard-linked regular files of a tree that the
/// measurement found, by inode. Each entry of a tree is on the device of
/// the target: an entry on another device refuses the tree.
#[derive(Debug, Default)]
struct LinkNames {
    /// For each object: its link count at the first name, and the number
    /// of its names that the measurement found.
    objects: HashMap<u64, (u64, u64)>,
    /// A later name of an object had another link count than the first:
    /// a name was added or removed during the measurement.
    changed: bool,
}

impl LinkNames {
    /// Records one name of the object of `metadata`. Returns whether it is
    /// the first name that the measurement found.
    fn note(&mut self, metadata: &Metadata) -> bool {
        match self.objects.entry(metadata.inode) {
            Entry::Vacant(vacant) => {
                vacant.insert((metadata.link_count, 1));
                true
            }
            Entry::Occupied(mut occupied) => {
                let (links, found) = occupied.get_mut();
                *found = found.saturating_add(1);
                if *links != metadata.link_count {
                    self.changed = true;
                }
                false
            }
        }
    }

    /// Whether the measurement found each name of each object in the tree,
    /// and no link count changed.
    fn are_confined(&self) -> bool {
        !self.changed && self.objects.values().all(|(links, found)| found == links)
    }
}

/// The bounds of a directory target that the binding of the plan gives.
#[derive(Debug, Clone, Copy)]
pub(super) struct TreeBounds<'a> {
    pub(super) tree_digest: Option<&'a ContentDigest>,
    /// The work charge of the binding.
    pub(super) charge: WorkCharge,
    /// How a regular file with more than one name is treated.
    pub(super) hard_links: TreeHardLinks,
    /// Whether a Git marker (`.git`) at any depth refuses the tree.
    pub(super) refuse_repositories: bool,
    /// The Git objects that the plan admits, as the binding of the target
    /// lists them. Each other Git marker and Git directory refuses the
    /// tree. Empty for a target with no admitted repository.
    pub(super) admitted: &'a [AdmittedRepository],
}

/// The path of a Git object relative to the target: `path` without the
/// first `target_len` bytes and the separator, and then `name` when the
/// object is an entry of the directory at `path`.
fn relative_object(path: &[u8], target_len: usize, name: Option<&[u8]>) -> Vec<u8> {
    let mut relative: Vec<u8> = path
        .get(target_len..)
        .unwrap_or_default()
        .strip_prefix(b"/")
        .unwrap_or_default()
        .to_vec();
    if let Some(name) = name {
        if !relative.is_empty() {
            relative.push(b'/');
        }
        relative.extend_from_slice(name);
    }
    relative
}

/// The kinds of an admitted Git directory: the `.git` directory of a
/// checkout read as a Git directory, a bare mirror, and the Git directory
/// of a submodule in `.git/modules`.
const GIT_DIRECTORY_KINDS: [RepositoryKind; 3] = [
    RepositoryKind::Checkout,
    RepositoryKind::BareMirror,
    RepositoryKind::Submodule,
];

/// The kinds of an admitted `.git` entry of the type `kind`: a directory
/// is the `.git` directory of a checkout, and a regular file is the `.git`
/// file of the work tree of a submodule. Each other type has no kind.
fn marker_kinds(kind: Kind) -> &'static [RepositoryKind] {
    match kind {
        Kind::Directory => &[RepositoryKind::Checkout],
        Kind::File => &[RepositoryKind::SubmoduleGitFile],
        Kind::Symlink | Kind::Other => &[],
    }
}

/// Whether the plan admits the Git object at `relative` with the identity
/// `object` and one of the kinds `kinds`. The identity is that of the open
/// descriptor or of the `fstatat` of the entry, not a path string: a
/// replaced object has another inode.
fn is_admitted(
    admitted: &[AdmittedRepository],
    relative: &[u8],
    object: Option<FileObjectEvidence>,
    kinds: &[RepositoryKind],
) -> bool {
    object.is_some_and(|object| {
        !relative.is_empty()
            && admitted.iter().any(|entry| {
                entry.path.as_bytes() == relative
                    && entry.object == object
                    && kinds.contains(&entry.kind)
                    // A checkout is the `.git` directory of a work tree,
                    // never a Git directory at another name.
                    && (entry.kind != RepositoryKind::Checkout
                        || relative
                            .rsplit(|byte| *byte == b'/')
                            .next()
                            .is_some_and(nested_git::is_marker))
            })
    })
}

/// The read-only measurement of a directory target.
struct Measure<'a> {
    /// The length of the path of the target.
    target_len: usize,
    /// The Git objects that the plan admits.
    admitted: &'a [AdmittedRepository],
    limits: &'a ExecutorLimits,
    /// The home directory and each directory that contains it.
    home: &'a HomeGuard,
    device: DeviceNumber,
    /// The owner of the target directory, which is the owner of the plan.
    owner: u32,
    /// How a regular file with more than one name is treated.
    hard_links: TreeHardLinks,
    /// The names of each hard-linked regular file, for
    /// [`TreeHardLinks::Confined`].
    link_names: LinkNames,
    /// Whether a Git marker refuses the tree: true for an eviction.
    refuse_repositories: bool,
    injection: &'a Injection,
    entries: u64,
    /// The allocated bytes of the measured entries below the target. A
    /// regular file with more than one name is counted one time, at its
    /// first name, for [`TreeHardLinks::Confined`], as the measurement of
    /// the rule counts it. For [`TreeHardLinks::Permit`] it is not counted:
    /// a scan counts its bytes only at the first name that it reads, which
    /// can be outside the target, and the removal of one of its names
    /// releases no storage.
    allocated: u64,
}

impl Measure<'_> {
    /// Adds the allocated bytes of `metadata` to the sum. A negative
    /// block count is not a valid measurement, and it makes the sum the
    /// largest value, so that the comparison with the charge refuses the
    /// tree.
    fn add_allocated(&mut self, metadata: &Metadata) {
        let bytes: u64 = u64::try_from(metadata.blocks)
            .ok()
            .and_then(|blocks| blocks.checked_mul(BLOCK_BYTES))
            .unwrap_or(u64::MAX);
        self.allocated = self.allocated.saturating_add(bytes);
    }

    /// Counts one measured entry below the target and checks it: the entry
    /// bound, the device, the owner, the locking flags, and for an eviction
    /// the number of names of a regular file. Adds its allocated bytes.
    fn admit_entry(&mut self, metadata: &Metadata) -> Result<(), Refusal> {
        self.entries = self.entries.saturating_add(1);
        if self.entries > self.limits.max_tree_entries() {
            return Err(Refusal::skipped(Cause::limits(code::TREE_ENTRY_LIMIT)));
        }
        if metadata.device != Some(self.device) {
            return Err(Refusal::skipped(Cause::evidence(code::MOUNT_CROSSED)));
        }
        // The plan has the owner of the target only. An entry of another
        // owner is not data of the owning user: the write permission on its
        // directory permits the unlink, and the plan does not.
        if metadata.owner != self.owner {
            return Err(Refusal::skipped(Cause::eligibility(
                code::TREE_ENTRY_OWNER_MISMATCH,
            )));
        }
        if metadata.locked {
            return Err(Refusal::skipped(Cause::eligibility(code::LOCKED_OBJECT)));
        }
        let counted: bool = if metadata.kind == Kind::Directory || metadata.link_count <= 1 {
            true
        } else {
            match (self.hard_links, metadata.kind) {
                (TreeHardLinks::Refuse, Kind::File) => {
                    return Err(Refusal::skipped(Cause::eligibility(
                        code::TARGET_HARD_LINKED,
                    )));
                }
                // The object counts one time, at its first name, as the
                // measurement of the rule counts it. A symbolic link with
                // more than one name too.
                (TreeHardLinks::Confined | TreeHardLinks::Shared, _) => {
                    self.link_names.note(metadata)
                }
                (TreeHardLinks::Permit, Kind::File | Kind::Symlink) => {
                    self.link_names.note(metadata);
                    metadata.kind == Kind::Symlink
                }
                _ => true,
            }
        };
        if counted {
            self.add_allocated(metadata);
        }
        Ok(())
    }
}

impl Measure<'_> {
    /// For an eviction, refuses the open directory `directory` at `path`
    /// when it is a Git directory that the plan does not admit with the
    /// identity of the open descriptor.
    fn admit_git_directory(&self, directory: BorrowedFd<'_>, path: &[u8]) -> Result<(), Refusal> {
        if !self.refuse_repositories
            || !nested_git::is_git_directory(directory)
                .map_err(|error| Refusal::read_failure(&error))?
        {
            return Ok(());
        }
        let opened: Metadata =
            native::stat_descriptor(directory).map_err(|error| Refusal::read_failure(&error))?;
        let relative: Vec<u8> = relative_object(path, self.target_len, None);
        if is_admitted(
            self.admitted,
            &relative,
            identity_of(&opened),
            &GIT_DIRECTORY_KINDS,
        ) {
            Ok(())
        } else {
            Err(Refusal::skipped(Cause::eligibility(
                code::NESTED_REPOSITORY,
            )))
        }
    }

    /// For an eviction, refuses the entry `name` at `path` with `metadata`
    /// when it is a `.git` marker that the plan does not admit.
    fn admit_marker(&self, name: &CStr, path: &[u8], metadata: &Metadata) -> Result<(), Refusal> {
        if self.refuse_repositories
            && nested_git::is_marker(name.to_bytes())
            && !is_admitted(
                self.admitted,
                &relative_object(path, self.target_len, None),
                identity_of(metadata),
                marker_kinds(metadata.kind),
            )
        {
            return Err(Refusal::skipped(Cause::eligibility(
                code::NESTED_REPOSITORY,
            )));
        }
        Ok(())
    }
}

impl Measure<'_> {
    /// Opens the directory `name` of `parent`, compares it with
    /// `expected`, and measures its entries. `level` is 1 for the target
    /// directory. `path` is the path of the directory.
    fn directory(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &CStr,
        expected: &Metadata,
        level: u32,
        path: &mut Vec<u8>,
    ) -> Result<Vec<Snapshot>, Refusal> {
        if level > self.limits.max_tree_depth() {
            return Err(Refusal::skipped(Cause::limits(code::TREE_DEPTH_LIMIT)));
        }
        // The parent directory of the target, and one stream for each
        // level to this one.
        if level.saturating_add(1) > self.limits.max_open_descriptors() {
            return Err(Refusal::skipped(Cause::limits(code::DESCRIPTOR_LIMIT)));
        }
        if expected.dataless {
            return Err(Refusal::skipped(Cause::eligibility(
                code::DATALESS_DIRECTORY,
            )));
        }
        // An entry of a locked directory cannot be removed, so the removal
        // would stop after a part of the tree.
        if expected.locked {
            return Err(Refusal::skipped(Cause::eligibility(code::LOCKED_OBJECT)));
        }
        let changed = || {
            let code: &'static str = if level == 1 {
                code::TARGET_IDENTITY_CHANGED
            } else {
                code::TREE_CHANGED
            };
            Refusal::skipped(Cause::evidence(code))
        };
        let descriptor: OwnedFd = open_checked(parent, name, expected, self.injection, path)
            .map_err(|failure| match failure {
                OpenFailure::Changed => changed(),
                OpenFailure::Read(error) => Refusal::read_failure(&error),
            })?;
        // A Git directory with no `.git` name, as of a bare repository,
        // or the `.git` directory of a checkout. Only a Git directory that
        // the plan admits, with the identity of the open descriptor, is
        // measured.
        self.admit_git_directory(descriptor.as_fd(), path)?;
        let mut stream: DirStream = DirStream::from_descriptor(descriptor)
            .map_err(|error| Refusal::read_failure(&error))?;
        let mut entries: Vec<Snapshot> = Vec::new();
        let mut buffer: Vec<u8> = Vec::new();
        let directory_length: usize = path.len();
        loop {
            match stream.next_name(&mut buffer) {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => return Err(Refusal::read_failure(&error)),
            }
            let Ok(entry_name) = CString::from_vec_with_nul(buffer.clone()) else {
                return Err(Refusal {
                    cause: Cause::native(code::NATIVE_ERROR),
                    stop_reason: svalnir_core::action::StopReason::Failed,
                });
            };
            path.truncate(directory_length);
            push_name(path, &entry_name);
            let metadata: Metadata = match native::stat_at(stream.descriptor(), &entry_name) {
                Ok(metadata) => self.injection.observe(path, metadata),
                // The entry went away after `readdir` gave its name.
                Err(error) if is_absent(&error) => continue,
                Err(error) => return Err(Refusal::read_failure(&error)),
            };
            self.admit_entry(&metadata)?;
            // A Git repository in the tree of an eviction: its commits and
            // changes can exist nowhere else. The check is in the
            // measurement, so the whole tree is refused before the first
            // call (`docs/CLEANUP_RULES.md` section 6).
            self.admit_marker(&entry_name, path, &metadata)?;
            let children: Vec<Snapshot> = match metadata.kind {
                Kind::Other => {
                    return Err(Refusal::skipped(Cause::eligibility(
                        code::UNSUPPORTED_FILE_TYPE,
                    )));
                }
                // A cloud placeholder: its removal can remove the copy in
                // the cloud. The measurement reads only its metadata.
                Kind::File if metadata.dataless => {
                    return Err(Refusal::skipped(Cause::eligibility(code::DATALESS_OBJECT)));
                }
                Kind::Directory
                    if identity_of(&metadata)
                        .is_some_and(|object| self.home.has_object(object)) =>
                {
                    // A directory with more than one name, as on a volume
                    // with directory hard links, can be the home directory
                    // inside a tree. The measurement refuses the whole
                    // tree before the first mutation call.
                    return Err(Refusal::skipped(Cause::eligibility(
                        code::HOME_DIRECTORY_PROTECTED,
                    )));
                }
                Kind::Directory => self.directory(
                    stream.descriptor(),
                    &entry_name,
                    &metadata,
                    level.saturating_add(1),
                    path,
                )?,
                Kind::File | Kind::Symlink => Vec::new(),
            };
            entries.push(Snapshot {
                name: entry_name,
                metadata,
                children,
            });
        }
        path.truncate(directory_length);
        Ok(entries)
    }
}

/// Why a directory was not opened.
enum OpenFailure {
    /// The name is absent, is a symbolic link, is not a directory, or is
    /// another directory than the measured one.
    Changed,
    /// The call failed for another reason.
    Read(io::Error),
}

/// Opens the directory `name` of `parent` with no-follow protection and
/// compares the open object with `expected`.
fn open_checked(
    parent: BorrowedFd<'_>,
    name: &CStr,
    expected: &Metadata,
    injection: &Injection,
    path: &[u8],
) -> Result<OwnedFd, OpenFailure> {
    let descriptor: OwnedFd = match native::open_directory_at(parent, name) {
        Ok(descriptor) => descriptor,
        Err(error) if is_absent(&error) || is_not_directory(&error) => {
            return Err(OpenFailure::Changed);
        }
        Err(error) => return Err(OpenFailure::Read(error)),
    };
    let opened: Metadata = match native::stat_descriptor(descriptor.as_fd()) {
        Ok(opened) => injection.observe(path, opened),
        Err(error) => return Err(OpenFailure::Read(error)),
    };
    let same: bool = opened.kind == Kind::Directory
        && identity_of(&opened).is_some()
        && identity_of(&opened) == identity_of(expected);
    if same {
        Ok(descriptor)
    } else {
        Err(OpenFailure::Changed)
    }
}

/// What the removal did for one measured entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Attempt {
    /// The entry was absent before its call. No call was issued for it.
    Vanished,
    /// No call was issued for the entry: it changed, or a read-only call
    /// failed.
    NotAttempted(Refusal),
    /// The call was issued.
    Called(EntryOutcome),
    /// The stop signal gave a stop. No call was issued for the entry. For
    /// a directory, the calls for a part of its entries were possibly
    /// issued before the stop.
    Stopped(Stop),
}

/// The result of the removal of a directory target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TreeRemoval {
    /// What the removal did for the target directory itself.
    pub(super) root: Attempt,
    /// The work of the calls.
    pub(super) work: ProcessedWork,
    /// The cause of the first entry that was not removed.
    pub(super) first_cause: Option<Cause>,
    /// The cause of the first call whose effect is not established.
    pub(super) indeterminate: Option<Cause>,
    /// Whether a mutation call was issued for an entry of the tree.
    pub(super) called: bool,
}

/// The removal pass over the measured tree.
struct Removal<'a> {
    injection: &'a Injection,
    stop: &'a dyn StopSignal,
    /// The stop that the signal gave. It stays for each later entry.
    stopped: Option<Stop>,
    /// The entries that were started after the last reading of the signal.
    since_check: u32,
    called: bool,
    work: ProcessedWork,
    first_cause: Option<Cause>,
    indeterminate: Option<Cause>,
    /// Whether a Git repository that appears during the removal stops it:
    /// true for an eviction.
    refuse_repositories: bool,
    /// The length of the path of the target.
    target_len: usize,
    /// The Git objects that the plan admits.
    admitted: &'a [AdmittedRepository],
    /// The cause that stopped the removal before its end. Each later entry
    /// gets no call.
    halted: Option<Cause>,
    /// For an eviction: whether a regular file that has more names than
    /// the removal leaves it stops the removal.
    hard_links: TreeHardLinks,
    /// For an eviction, the number of names of each hard-linked regular
    /// file of the tree that the removal has not removed yet, by inode,
    /// from the link count of the measurement.
    remaining_names: HashMap<u64, u64>,
    depth: u32,
    owner: u32,
}

impl Removal<'_> {
    fn grant_owner_access(&self, parent: BorrowedFd<'_>, path: &[u8]) -> bool {
        if self.depth < 2 {
            return false;
        }
        let directory: &[u8] = path
            .iter()
            .rposition(|byte| *byte == b'/')
            .map_or(path, |end| &path[..end]);
        let Ok(measured) = native::stat_descriptor(parent) else {
            return false;
        };
        let measured: Metadata = self.injection.observe(directory, measured);
        measured.kind == Kind::Directory
            && measured.owner == self.owner
            && measured.mode & OWNER_ACCESS != OWNER_ACCESS
            && native::add_owner_access(parent, measured.mode).is_ok()
    }

    fn note(&mut self, cause: &Cause) {
        if self.first_cause.is_none() {
            self.first_cause = Some(cause.clone());
        }
    }

    fn remain(&mut self, entries: u64) {
        add_entries(
            &mut self.work.remaining_entries,
            &mut self.work.exact,
            entries,
        );
    }

    /// Removes one measured entry and counts the result. `path` is the
    /// path of the entry.
    fn entry(
        &mut self,
        parent: BorrowedFd<'_>,
        snapshot: &Snapshot,
        path: &mut Vec<u8>,
    ) -> Attempt {
        let (attempt, checked): (Attempt, Option<Metadata>) = self.attempt(parent, snapshot, path);
        match &attempt {
            // `attempt` counted the entries that the stop left.
            Attempt::Stopped(_) => {}
            // The name is absent. That does not show where the object is:
            // another actor can have moved the subtree.
            Attempt::Vanished => add_entries(
                &mut self.work.vanished_entries,
                &mut self.work.exact,
                snapshot.entries(),
            ),
            Attempt::Called(EntryOutcome::Absent) => {
                add_entries(&mut self.work.vanished_entries, &mut self.work.exact, 1);
            }
            Attempt::NotAttempted(refusal) => {
                self.note(&refusal.cause);
                // No entry of the subtree was removed.
                self.remain(snapshot.entries());
            }
            Attempt::Called(EntryOutcome::Removed { errno, .. }) => {
                // The sizes are those of the comparison immediately before
                // the call, not those of the earlier measurement.
                count_removed(
                    &mut self.work,
                    checked.as_ref().unwrap_or(&snapshot.metadata),
                );
                // The call returned an error number: the removal is
                // possible, not established.
                if errno.is_some() {
                    self.work.exact = false;
                }
            }
            Attempt::Called(EntryOutcome::NoEffect { cause, .. }) => {
                self.note(cause);
                self.remain(1);
            }
            Attempt::Called(EntryOutcome::Unknown { cause, .. }) => {
                if self.indeterminate.is_none() {
                    self.indeterminate = Some(cause.clone());
                }
                self.remain(1);
            }
        }
        attempt
    }

    /// Read the stop signal after enumeration and at each directory.
    fn stop_before(&mut self, snapshot: &Snapshot) -> Option<Stop> {
        if self.stopped.is_some() {
            return self.stopped;
        }
        self.since_check = self.since_check.saturating_add(1);
        if snapshot.metadata.kind == Kind::Directory || self.since_check >= STOP_CHECK_ENTRIES {
            self.since_check = 0;
            self.stopped = self.stop.check();
        }
        self.stopped
    }

    /// The attempt of an entry with the identity of the measurement that
    /// changed after it in a way that refuses its call, if it did.
    fn changed_since_measurement(&mut self, current: &Metadata) -> Option<Attempt> {
        // A file that became a cloud placeholder after the measurement gets
        // no call. The directories above it stay, and the result follows
        // the rules of a partial removal.
        if current.kind == Kind::File && current.dataless {
            return Some(Attempt::NotAttempted(Refusal::skipped(Cause::eligibility(
                code::DATALESS_OBJECT,
            ))));
        }
        // An entry that got a locking flag after the measurement gets no
        // call, as a placeholder does.
        if current.locked {
            return Some(Attempt::NotAttempted(Refusal::skipped(Cause::eligibility(
                code::LOCKED_OBJECT,
            ))));
        }
        // For an eviction, a regular file with more names than the
        // measurement and the earlier calls leave it got a name after the
        // measurement, which can be outside the tree. The removal stops: no
        // later entry is removed, and a directory that keeps an entry stays.
        self.name_appeared(current)
    }

    /// For an eviction, compares the link count of the regular file of
    /// `current` with the names that the removal has not removed yet: the
    /// remaining names of a hard-linked file of the measurement, or one
    /// name. A larger count stops the removal with `target_hard_linked`.
    fn name_appeared(&mut self, current: &Metadata) -> Option<Attempt> {
        if !self.hard_links.is_eviction() || current.kind != Kind::File {
            return None;
        }
        let expected: u64 = self
            .remaining_names
            .get(&current.inode)
            .copied()
            .unwrap_or(1);
        if current.link_count <= expected {
            return None;
        }
        let cause: Cause = Cause::eligibility(code::TARGET_HARD_LINKED);
        self.halted = Some(cause.clone());
        Some(Attempt::NotAttempted(Refusal::skipped(cause)))
    }

    /// For an eviction, reads the names of the open directory `directory`
    /// at `path` again before the removal of its entries. A Git repository
    /// that a process made there after the measurement, and each Git object
    /// that the plan does not admit with the same identity, stops the
    /// removal before it removes an entry of the directory, so the new work
    /// tree stays. Returns the attempt of the directory when it gets no
    /// call.
    fn repository_appeared(&mut self, directory: BorrowedFd<'_>, path: &[u8]) -> Option<Attempt> {
        if !self.refuse_repositories {
            return None;
        }
        match nested_git::git_objects_now(directory) {
            Ok(objects) => {
                let admitted: bool = objects.iter().all(|found| {
                    let kinds: &[RepositoryKind] = match (&found.name, found.kind) {
                        (None, _) => &GIT_DIRECTORY_KINDS,
                        (Some(_), kind) => marker_kinds(kind),
                    };
                    is_admitted(
                        self.admitted,
                        &relative_object(path, self.target_len, found.name.as_deref()),
                        found.object,
                        kinds,
                    )
                });
                if admitted {
                    return None;
                }
                let cause: Cause = Cause::eligibility(code::NESTED_REPOSITORY);
                self.halted = Some(cause.clone());
                Some(Attempt::NotAttempted(Refusal::skipped(cause)))
            }
            Err(error) => Some(Attempt::NotAttempted(Refusal::read_failure(&error))),
        }
    }

    fn same_version(&self, expected: &Metadata, current: &Metadata) -> bool {
        if expected.owner != current.owner {
            return false;
        }
        if current.kind == Kind::Directory {
            return true;
        }
        let links_left = self
            .remaining_names
            .get(&current.inode)
            .copied()
            .unwrap_or(expected.link_count);
        current.size == expected.size
            && current.modified == expected.modified
            && current.mode == expected.mode
            && current.link_count == links_left
            && (current.changed == expected.changed || links_left < expected.link_count)
    }

    fn checked_unlink(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &CStr,
        measured: &Metadata,
    ) -> Result<io::Result<()>, Cause> {
        let directory = measured.kind == Kind::Directory;
        let current = match native::stat_at(parent, name) {
            Ok(value) => value,
            Err(error) => return Err(read_cause(error.raw_os_error())),
        };
        if current.kind != measured.kind
            || identity_of(&current) != identity_of(measured)
            || current.owner != measured.owner
            || current.dataless
            || current.locked
            || (!directory && current != *measured)
        {
            return Err(Cause::evidence(code::TREE_CHANGED));
        }
        self.called = true;
        Ok(native::unlink_at(parent, name, directory))
    }

    fn unlink_entry(
        &mut self,
        parent: BorrowedFd<'_>,
        name: &CStr,
        measured: &Metadata,
        path: &[u8],
    ) -> Result<EntryOutcome, Attempt> {
        let mut result = self.checked_unlink(parent, name, measured);
        if matches!(&result, Ok(Err(error)) if error.raw_os_error() == Some(libc::EACCES))
            && self.grant_owner_access(parent, path)
        {
            result = self.checked_unlink(parent, name, measured);
        }
        match result {
            Ok(result) => Ok(settle_unlink(
                &result,
                parent,
                name,
                identity_of(measured),
                self.injection,
                path,
            )),
            Err(cause) if self.called && measured.kind == Kind::Directory => {
                if cause.code == code::ENTRY_ABSENT {
                    Ok(EntryOutcome::Absent)
                } else {
                    Ok(EntryOutcome::NoEffect { errno: None, cause })
                }
            }
            Err(cause) if cause.code == code::ENTRY_ABSENT => Err(Attempt::Vanished),
            Err(cause) => Err(Attempt::NotAttempted(Refusal::skipped(cause))),
        }
    }

    /// The result has the measurement of the comparison before the call,
    /// when the comparison was done.
    fn attempt(
        &mut self,
        parent: BorrowedFd<'_>,
        snapshot: &Snapshot,
        path: &mut Vec<u8>,
    ) -> (Attempt, Option<Metadata>) {
        if let Some(stop) = self.stop_before(snapshot) {
            // No entry of the subtree gets a call.
            self.remain(snapshot.entries());
            return (Attempt::Stopped(stop), None);
        }
        if let Some(cause) = &self.halted {
            return (Attempt::NotAttempted(Refusal::skipped(cause.clone())), None);
        }
        let name: &CStr = &snapshot.name;
        let changed = || {
            (
                Attempt::NotAttempted(Refusal::skipped(Cause::evidence(code::TREE_CHANGED))),
                None,
            )
        };
        let current: Metadata = match native::stat_at(parent, name) {
            Ok(current) => self.injection.observe(path, current),
            Err(error) if is_absent(&error) => return (Attempt::Vanished, None),
            Err(error) => {
                return (
                    Attempt::NotAttempted(Refusal {
                        cause: read_cause(error.raw_os_error()),
                        stop_reason: svalnir_core::action::StopReason::Failed,
                    }),
                    None,
                );
            }
        };
        let object: Option<FileObjectEvidence> = identity_of(&snapshot.metadata);
        if object.is_none()
            || identity_of(&current) != object
            || current.kind != snapshot.metadata.kind
        {
            return changed();
        }
        if let Some(attempt) = self.changed_since_measurement(&current) {
            return (attempt, None);
        }
        if !self.same_version(&snapshot.metadata, &current) {
            return changed();
        }
        self.injection.reach(Checkpoint::EntryChecked, path);
        let is_directory: bool = snapshot.metadata.kind == Kind::Directory;
        let remaining_before: EntryCount = self.work.remaining_entries;
        let indeterminate_before: bool = self.indeterminate.is_some();
        if is_directory {
            let descriptor: OwnedFd =
                match open_checked(parent, name, &snapshot.metadata, self.injection, path) {
                    Ok(descriptor) => descriptor,
                    Err(OpenFailure::Changed) => return changed(),
                    Err(OpenFailure::Read(error)) => {
                        return (Attempt::NotAttempted(Refusal::read_failure(&error)), None);
                    }
                };
            if let Some(attempt) = self.repository_appeared(descriptor.as_fd(), path) {
                return (attempt, None);
            }
            let directory_length: usize = path.len();
            self.depth += 1;
            for child in &snapshot.children {
                path.truncate(directory_length);
                push_name(path, &child.name);
                let _attempt: Attempt = self.entry(descriptor.as_fd(), child, path);
            }
            self.depth -= 1;
            path.truncate(directory_length);
            // The descriptor is closed before the directory is removed.
            drop(descriptor);
            // A stop in the entries of the directory: the directory is not
            // empty, and it gets no call. Its entries are counted.
            if let Some(stop) = self.stopped {
                self.remain(1);
                return (Attempt::Stopped(stop), None);
            }
        }
        let mut outcome = match self.unlink_entry(parent, name, &current, path) {
            Ok(outcome) => outcome,
            Err(attempt) => return (attempt, None),
        };
        if !is_directory {
            // A removal that is possible or not known, and a name that is
            // absent at the call, count as one name less: the check of a
            // later name of the object is then stricter, not weaker. Only a
            // call that had no effect leaves the count.
            if !matches!(outcome, EntryOutcome::NoEffect { .. })
                && let Some(remaining) = self.remaining_names.get_mut(&current.inode)
            {
                *remaining = remaining.saturating_sub(1);
            }
            return (Attempt::Called(outcome), Some(current));
        }
        let children_done: bool = self.work.remaining_entries == remaining_before
            && self.indeterminate.is_some() == indeterminate_before;
        match &mut outcome {
            // The directory was empty when the call ran, so no entry of it
            // remains. An entry that was counted as remaining went away by
            // another cause, and the sums are not exact.
            EntryOutcome::Removed { .. } if !children_done => {
                self.work.remaining_entries = remaining_before;
                self.work.exact = false;
            }
            // Each measured entry is gone and the directory is not empty:
            // an entry appeared after the measurement. That is a changed
            // target, not a refusal of the backend.
            EntryOutcome::NoEffect { errno, cause }
                if children_done && matches!(errno, Some(libc::ENOTEMPTY | libc::EEXIST)) =>
            {
                *cause = Cause::evidence(code::TREE_CHANGED);
            }
            _ => {}
        }
        (Attempt::Called(outcome), Some(current))
    }
}

pub(super) fn verify_leaf(located: &Located, digest: &ContentDigest) -> Result<(), Refusal> {
    if Snapshot::leaf(located).digest() != *digest {
        return Err(Refusal::skipped(Cause::evidence(code::TREE_CHANGED)));
    }
    let current = native::stat_at(located.parent.as_fd(), &located.name)
        .map_err(|error| Refusal::read_failure(&error))?;
    if located.metadata != current {
        return Err(Refusal::skipped(Cause::evidence(code::TREE_CHANGED)));
    }
    Ok(())
}

#[must_use]
pub fn tree_digest(
    file: &svalnir_core::action::FileBinding,
    home: Option<&LosslessPath>,
) -> Option<ContentDigest> {
    Some(tree_snapshot(file, home)?.digest())
}

pub(crate) fn scanned_tree_digest(
    file: &svalnir_core::action::FileBinding,
    home: Option<&LosslessPath>,
    started: svalnir_core::time::WallTime,
) -> Option<ContentDigest> {
    let snapshot = tree_snapshot(file, home)?;
    let cutoff = (
        started.unix_seconds(),
        i64::from(started.subsecond_nanoseconds()),
    );
    (snapshot.entries() == file.charge.items.get() && snapshot.unchanged_since(cutoff))
        .then(|| snapshot.digest())
}

fn tree_snapshot(
    file: &svalnir_core::action::FileBinding,
    home: Option<&LosslessPath>,
) -> Option<Snapshot> {
    use super::model::{ApprovedRoot, ApprovedRoots, path_components};
    use super::resolve::{Resolution, locate};
    let _materialization = crate::scan::MaterializationOff::for_this_thread();
    let home = HomeGuard::anchor(path_components(home?.as_bytes(), true)?).ok()?;
    let roots = ApprovedRoots::new(vec![ApprovedRoot {
        root_id: file.root_id.clone(),
        path: file.root_path.clone(),
        object: file.root_object,
        volume_id: file.volume_id.clone(),
        mount_id: file.mount_id.clone(),
    }])
    .ok()?;
    let injection = Injection::default();
    let Resolution::Located(located) = locate(file, &roots, &home, &injection) else {
        return None;
    };
    snapshot_at(
        &located,
        file.charge,
        &home,
        &ExecutorLimits::default(),
        &injection,
    )
    .ok()
}

pub(super) fn verify_trash(
    located: &Located,
    charge: WorkCharge,
    digest: &ContentDigest,
    home: &HomeGuard,
    limits: &ExecutorLimits,
    injection: &Injection,
) -> Result<(), Refusal> {
    if located.metadata.kind != Kind::Directory {
        return verify_leaf(located, digest);
    }
    if snapshot_at(located, charge, home, limits, injection)?.digest() != *digest {
        return Err(Refusal::skipped(Cause::evidence(code::TREE_CHANGED)));
    }
    Ok(())
}

fn snapshot_at(
    located: &Located,
    charge: WorkCharge,
    home: &HomeGuard,
    limits: &ExecutorLimits,
    injection: &Injection,
) -> Result<Snapshot, Refusal> {
    if located.metadata.kind != Kind::Directory {
        return Ok(Snapshot::leaf(located));
    }
    let tree = TreeBounds {
        charge,
        tree_digest: None,
        hard_links: TreeHardLinks::Permit,
        refuse_repositories: false,
        admitted: &[],
    };
    let (snapshot, _) = measure_tree(located, tree, home, limits, injection)?;
    Ok(snapshot)
}

fn measure_tree(
    located: &Located,
    tree: TreeBounds<'_>,
    home: &HomeGuard,
    limits: &ExecutorLimits,
    injection: &Injection,
) -> Result<(Snapshot, LinkNames), Refusal> {
    let mut path: Vec<u8> = located.path.clone();
    let mut measure = Measure {
        target_len: located.path.len(),
        admitted: tree.admitted,
        limits,
        home,
        device: located.device,
        owner: located.metadata.owner,
        hard_links: tree.hard_links,
        link_names: LinkNames::default(),
        refuse_repositories: tree.refuse_repositories,
        injection,
        entries: 0,
        allocated: 0,
    };
    let children: Vec<Snapshot> = measure.directory(
        located.parent.as_fd(),
        &located.name,
        &located.metadata,
        1,
        &mut path,
    )?;
    // A hard-linked file of a confined tree with a name that the
    // measurement did not find in the tree: the removal of the names in the
    // tree would free no storage of the object. Nothing is removed.
    let names_accepted: bool = match tree.hard_links {
        TreeHardLinks::Confined => measure.link_names.are_confined(),
        // A name outside the tree is accepted; a link count that changed
        // during the measurement is not.
        TreeHardLinks::Shared => !measure.link_names.changed,
        TreeHardLinks::Permit | TreeHardLinks::Refuse => true,
    };
    if !names_accepted {
        return Err(Refusal::skipped(Cause::eligibility(
            code::TARGET_HARD_LINKED,
        )));
    }
    // The measured entries and the target.
    let entries: u64 = measure.entries.saturating_add(1);
    if entries > tree.charge.items.get() || measure.allocated > tree.charge.work_bytes.get() {
        return Err(Refusal::skipped(Cause::evidence(code::TARGET_GREW)));
    }
    let root = Snapshot {
        name: located.name.clone(),
        metadata: located.metadata,
        children,
    };
    Ok((root, measure.link_names))
}

/// Removes a revalidated directory target.
///
/// # Errors
///
/// Returns the [`Refusal`] of the measurement when the tree is not
/// permitted, or when it is larger than `charge`, the work charge of the
/// binding: more entries, the target included, or more allocated bytes
/// below the target. No mutation call was issued then.
pub(super) fn remove_tree(
    located: &Located,
    tree: TreeBounds<'_>,
    home: &HomeGuard,
    limits: &ExecutorLimits,
    injection: &Injection,
    stop: &dyn StopSignal,
) -> Result<TreeRemoval, Refusal> {
    let (root, link_names) = measure_tree(located, tree, home, limits, injection)?;
    if tree
        .tree_digest
        .is_some_and(|sealed| *sealed != root.digest())
    {
        return Err(Refusal::skipped(Cause::evidence(code::TREE_CHANGED)));
    }
    injection.reach(Checkpoint::TreeEnumerated, &located.path);
    let mut removal = Removal {
        injection,
        stop,
        stopped: None,
        since_check: 0,
        called: false,
        work: ProcessedWork::none(),
        first_cause: None,
        indeterminate: None,
        refuse_repositories: tree.refuse_repositories,
        target_len: located.path.len(),
        admitted: tree.admitted,
        halted: None,
        hard_links: tree.hard_links,
        remaining_names: link_names
            .objects
            .iter()
            .map(|(inode, (links, _))| (*inode, *links))
            .collect(),
        depth: 0,
        owner: located.metadata.owner,
    };
    let mut path: Vec<u8> = located.path.clone();
    let attempt: Attempt = removal.entry(located.parent.as_fd(), &root, &mut path);
    Ok(TreeRemoval {
        root: attempt,
        work: removal.work,
        first_cause: removal.first_cause,
        indeterminate: removal.indeterminate,
        called: removal.called,
    })
}
