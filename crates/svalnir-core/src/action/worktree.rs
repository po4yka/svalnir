use serde::{Deserialize, Serialize};

use crate::file::{FileObjectEvidence, LosslessPath};

pub const WORKTREE_RULE_ID: &str = "git.linked-worktree";

pub const MAX_WORKTREE_ITEMS: usize = 4096;

pub const MAX_WORKTREE_ITEM_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WorktreeFact<T> {
    Known(T),
    Unknown(String),
}

impl<T> WorktreeFact<T> {
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeCount {
    pub count: u64,
    pub more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeLanded {
    Yes,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeVerdict {
    HasWork,
    NotKnown,
    NoWorkSeen,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeFacts {
    pub locked: bool,
    pub modules: bool,
    pub staged_changes: WorktreeFact<bool>,
    pub changed_files: WorktreeFact<u64>,
    pub untracked_files: WorktreeFact<WorktreeCount>,
    pub ignored_entries: WorktreeFact<WorktreeCount>,
    pub unique_commits: WorktreeFact<u64>,
    pub landed: WorktreeFact<WorktreeLanded>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeWork {
    pub changed: Vec<LosslessPath>,
    pub untracked: Vec<LosslessPath>,
    pub ignored: Vec<LosslessPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeDirectory {
    pub path: LosslessPath,
    pub object: FileObjectEvidence,
    pub dot_git: FileObjectEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeBinding {
    pub record: LosslessPath,
    pub record_object: FileObjectEvidence,
    pub directory: Option<WorktreeDirectory>,
    pub head_commit: String,
    pub branch: Option<String>,
    pub facts: WorktreeFacts,
    pub verdict: WorktreeVerdict,
    pub work: WorktreeWork,
    pub with_work: bool,
}

fn is_object_name(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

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
    pub fn is_admissible(&self) -> bool {
        let facts: &WorktreeFacts = &self.facts;
        let commits_kept: bool = facts.unique_commits == WorktreeFact::Known(0);
        let verdict_agrees: bool = match (&self.directory, self.verdict) {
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
