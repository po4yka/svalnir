//! The worktree binding of a plan that moves one linked Git worktree to
//! the Trash (`docs/ACTION_CONTRACTS.md` section 7, `MoveToTrash`;
//! `docs/CLEANUP_RULES.md` section 12, `git.linked-worktree`).
//!
//! The binding is the sealed evidence of the inspection of the worktree:
//! the identities of its directory, of the `.git` file of that directory,
//! and of its record; the commit of its `HEAD`; each fact of the evidence
//! table; the verdict; and the work items. The coordinator makes the
//! inspection again before the first step and compares it with this
//! record. This module has the types and the checks that need no
//! observation only.

use serde::{Deserialize, Serialize};

use crate::file::{FileObjectEvidence, LosslessPath};

/// The identity of the rule whose plans have a worktree binding.
pub const WORKTREE_RULE_ID: &str = "git.linked-worktree";

/// The largest number of items in one list of [`WorktreeWork`]. A list
/// that the inspection could not give in full refuses a plan for a
/// worktree with work, because its confirmation cannot list each item.
pub const MAX_WORKTREE_ITEMS: usize = 4096;

/// The largest number of bytes of the paths of one list of
/// [`WorktreeWork`].
pub const MAX_WORKTREE_ITEM_BYTES: usize = 256 * 1024;

/// One fact of a worktree, or the stable name of the reason that it is not
/// known. A fact that is not known is never the absence of work.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WorktreeFact<T> {
    /// The fact.
    Known(T),
    /// The reason.
    Unknown(String),
}

impl<T> WorktreeFact<T> {
    /// The value of a known fact.
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }
}

/// The number of entries of a list of Git, and whether the list passed its
/// bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCount {
    /// The number of entries.
    pub count: u64,
    /// True when the list was longer than its bound.
    pub more: bool,
}

/// Whether the commit of the `HEAD` of a worktree is in the default branch
/// of its repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeLanded {
    /// The commit is that of the default branch or an ancestor of it.
    Yes,
    /// The commit is not in the history of the default branch.
    No,
}

/// The summary of the evidence of a worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeVerdict {
    /// A fact shows a change that no commit has, a file that Git does not
    /// track, or a commit that no branch has.
    HasWork,
    /// A fact is not known, so the absence of work is not shown.
    NotKnown,
    /// Each fact is known, and none shows work. The entries that Git
    /// ignores are not in the verdict.
    NoWorkSeen,
}

/// The facts of the evidence table of a worktree.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeFacts {
    /// Whether the record has the file `locked`.
    pub locked: bool,
    /// Whether the record has a `modules` directory.
    pub modules: bool,
    /// Whether the index has changes that the commit of `HEAD` does not
    /// have.
    pub staged_changes: WorktreeFact<bool>,
    /// The tracked files whose metadata differs from the index.
    pub changed_files: WorktreeFact<u64>,
    /// The files that Git does not track and does not ignore.
    pub untracked_files: WorktreeFact<WorktreeCount>,
    /// The entries that Git ignores.
    pub ignored_entries: WorktreeFact<WorktreeCount>,
    /// The commits of `HEAD` that no local branch has.
    pub unique_commits: WorktreeFact<u64>,
    /// Whether the commit of `HEAD` is in the default branch.
    pub landed: WorktreeFact<WorktreeLanded>,
}

/// The work items of a worktree, each relative to its directory, in the
/// sequence of Git or of the index.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeWork {
    /// The tracked files whose metadata differs from the index.
    pub changed: Vec<LosslessPath>,
    /// The files that Git does not track and does not ignore.
    pub untracked: Vec<LosslessPath>,
    /// The entries that Git ignores, with an ignored directory as one
    /// entry.
    pub ignored: Vec<LosslessPath>,
}

/// The directory of a worktree whose directory is present.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDirectory {
    /// The absolute path of the directory.
    pub path: LosslessPath,
    /// The device and the inode of the directory.
    pub object: FileObjectEvidence,
    /// The device and the inode of the `.git` file of the directory.
    pub dot_git: FileObjectEvidence,
}

/// The sealed evidence of the one linked worktree of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeBinding {
    /// The absolute path of the record `.git/worktrees/NAME`.
    pub record: LosslessPath,
    /// The device and the inode of the record directory.
    pub record_object: FileObjectEvidence,
    /// The directory of the worktree. `None` for a worktree whose
    /// directory is absent; the plan then has the record as its one
    /// target.
    pub directory: Option<WorktreeDirectory>,
    /// The commit of `HEAD`, as hexadecimal digits.
    pub head_commit: String,
    /// The local branch of `HEAD`, or `None` for a detached `HEAD`.
    pub branch: Option<String>,
    /// The facts.
    pub facts: WorktreeFacts,
    /// The verdict.
    pub verdict: WorktreeVerdict,
    /// The work items.
    pub work: WorktreeWork,
    /// True when the request had the explicit option for a worktree with
    /// work. A plan for a worktree with the verdict `has_work` needs it.
    pub with_work: bool,
}

/// Whether `text` is the object name of a commit: 40 or 64 lowercase
/// hexadecimal digits.
fn is_object_name(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether each list of `work` is in its bounds and has relative, plain
/// paths.
fn work_in_bounds(work: &WorktreeWork) -> bool {
    [&work.changed, &work.untracked, &work.ignored]
        .into_iter()
        .all(|list| {
            let bytes: usize = list.iter().map(|path| path.as_bytes().len()).sum();
            list.len() <= MAX_WORKTREE_ITEMS
                && bytes <= MAX_WORKTREE_ITEM_BYTES
                && list.iter().all(|path| {
                    let bytes: &[u8] = path.as_bytes();
                    !bytes.starts_with(b"/")
                        && bytes
                            .split(|byte| *byte == b'/')
                            .all(|part| !part.is_empty() && part != b"." && part != b"..")
                })
        })
}

impl WorktreeBinding {
    /// Whether the worktree is one that a plan can have
    /// (`docs/CLEANUP_RULES.md` section 12, "Removal mode"), by the
    /// sealed facts alone:
    ///
    /// - The fact "commits that no branch has" is known and zero.
    /// - The record is not locked and has no `modules` directory.
    /// - For a worktree whose directory is present: the verdict is
    ///   `no_work_seen`, or `has_work` with the explicit option and with
    ///   each list of the work items in full, so that the confirmation can
    ///   list each item.
    /// - The commit of `HEAD` is an object name, and the lists are in
    ///   their bounds.
    ///
    /// The use check, the catalog of protected file locations, and the
    /// `[protections]` table need an observation; they are not here.
    pub fn is_admissible(&self) -> bool {
        let facts: &WorktreeFacts = &self.facts;
        let commits_kept: bool = facts.unique_commits == WorktreeFact::Known(0);
        let verdict_agrees: bool = match (&self.directory, self.verdict) {
            // A worktree with no directory has no facts of a work tree.
            (None, _) | (Some(_), WorktreeVerdict::NoWorkSeen) => true,
            (Some(_), WorktreeVerdict::HasWork) => self.with_work && self.lists_complete(),
            (Some(_), WorktreeVerdict::NotKnown) => false,
        };
        commits_kept
            && !facts.locked
            && !facts.modules
            && verdict_agrees
            && is_object_name(&self.head_commit)
            && work_in_bounds(&self.work)
    }

    /// Whether the lists of the changed tracked files and of the files that
    /// Git does not track have each item of their facts, in the bounds of a
    /// list ([`MAX_WORKTREE_ITEMS`], [`MAX_WORKTREE_ITEM_BYTES`]).
    pub fn lists_complete(&self) -> bool {
        let bounded = |list: &[LosslessPath]| {
            list.len() <= MAX_WORKTREE_ITEMS
                && list.iter().map(|path| path.as_bytes().len()).sum::<usize>()
                    <= MAX_WORKTREE_ITEM_BYTES
        };
        if !bounded(&self.work.changed) || !bounded(&self.work.untracked) {
            return false;
        }
        let changed: bool = matches!(
            self.facts.changed_files,
            WorktreeFact::Known(count) if usize::try_from(count).ok() == Some(self.work.changed.len())
        );
        let untracked: bool = matches!(
            self.facts.untracked_files,
            WorktreeFact::Known(WorktreeCount { count, more: false })
                if usize::try_from(count).ok() == Some(self.work.untracked.len())
        );
        changed && untracked
    }
}
