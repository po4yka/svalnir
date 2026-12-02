//! The rule `git.linked-worktree` of `docs/CLEANUP_RULES.md` section 12:
//! the linked worktrees of the Git repositories below the directories
//! that the user names.
//!
//! The rule has the inspection mode and the manual Trash mode, and its
//! layout is `proposed`, so a released build makes no plan under it. It
//! finds no candidate and has no discovery for an eviction. A worktree can
//! hold work that exists nowhere else, so its removal is manual only: a
//! plan of `MoveToTrash` with the directory of one worktree and then its
//! record as its targets ([`WorktreeSubject`], [`WorktreeRule::recheck`]), which the executor moves to the
//! Trash with no Git command. The inspection reports, for each linked worktree, its branch or detached
//! state, whether its index has changes that no commit has, how many
//! tracked files changed in its work tree, how many files Git does not
//! track, how many commits of its `HEAD` no local branch has, and whether
//! that `HEAD` is in the default branch of the repository (the fact
//! "landed", which is not in the verdict).

mod index;
#[cfg(feature = "test-support")]
pub use self::index::fuzz_index;
mod inspect;
mod mark;
mod removal;

#[cfg(test)]
mod tests;

use svalnir_core::action::{Checked, ExecutorRole, FileObjectType, WorkCharge};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{RuleId, RuleRevisionId};
use svalnir_core::policy::RebuildCost;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::rule::{
    ActivityCheck, ActivityProtocol, AgeBasis, ApprovedRoot, DeletionMethod, HardLinkPolicy,
    LayoutSupport, LifecycleState, OwnerAttribution, Retention, RootBase, Rule, RuleBudget,
    RuleDeclaration, RuleExclusions, RuleMode, RuleOwner, RuleRef,
};

pub(in crate::rules) use inspect::MAX_DIRECTORY_ENTRIES;
pub use inspect::{
    Evidence, Landed, OrphanWorktree, RepositoryReport, UntrackedFiles, WorktreeHead, WorktreeHost,
    WorktreeInspection, WorktreeLimits, WorktreePresence, WorktreeReport, WorktreeVerdict,
};
pub use mark::{RemovalMark, removal_mark, removal_mark_label};
pub use removal::{
    GIT_UNAVAILABLE, WORKTREE_CHANGED, WORKTREE_DIRECTORY_NOT_MOVED, WORKTREE_RECHECK_UNAVAILABLE,
    WORKTREE_RECORD_CHANGED, WorktreeFileTarget, WorktreeStage, WorktreeSubject,
};

use super::projects::{RootKind, RootSource, SearchRootEntry, SearchRoots};
use super::registry::RegistryError;
use std::fs;
use std::path::{Path, PathBuf};

/// The worktree folders of coding tools, each with the name of its tool and
/// its path relative to the home directory (`docs/CLEANUP_RULES.md` section
/// 4, "Worktree folders of coding tools"). The documentation of each tool
/// names its folder; a tool whose documentation names none has no entry.
pub const TOOL_FOLDERS: [(&str, &str); 4] = [
    ("codex", ".codex/worktrees"),
    ("cursor", ".cursor/worktrees"),
    ("conductor", "conductor/workspaces"),
    ("grok", ".grok/worktrees"),
];

/// `roots` with each folder of [`TOOL_FOLDERS`] that is a directory below
/// `home`, as a search root of the source
/// [`RootSource::ToolCatalog`], in the sequence of the catalog. A folder that
/// does not exist gives no root and no error, and a folder that does not
/// fit in the bound of the search roots is left out. A catalog folder is a
/// search root only: it gives no authority.
#[must_use]
pub fn with_tool_folders(roots: &SearchRoots, home: &Path) -> SearchRoots {
    let mut result: SearchRoots = roots.clone();
    for (tool, relative) in TOOL_FOLDERS {
        let is_directory: bool =
            fs::symlink_metadata(home.join(relative)).is_ok_and(|metadata| metadata.is_dir());
        if !is_directory {
            continue;
        }
        let entry: SearchRootEntry = SearchRootEntry {
            relative: PathBuf::from(relative),
            kind: RootKind::Search,
            source: RootSource::ToolCatalog { tool },
        };
        if let Ok(more) = result.with_more(vec![entry]) {
            result = more;
        }
    }
    result
}

/// The identity of the rule.
pub const WORKTREE_RULE_ID: &str = "git.linked-worktree";

/// The revision of the rule.
pub const WORKTREE_RULE_REVISION: &str = "r2";

/// The layout of the rule: a linked worktree with its record in
/// `.git/worktrees/NAME` of the main repository.
pub const WORKTREE_LAYOUT: &str = "git-linked-worktree";

const MINUTE: u64 = 60_000_000_000;
const DAY: u64 = 86_400_000_000_000;
const GIBIBYTE: u64 = 1 << 30;

/// The declaration of the rule. Its layout is `proposed`, and the
/// implementation has the inspection mode and the manual Trash mode
/// (revision `r2`). The deletion method of the declaration is the
/// operation of the producer (`git worktree remove`), which no build runs:
/// the removal of this rule is a Trash transfer of `MoveToTrash`, and no
/// mode of the rule removes an entry permanently.
///
/// The retention, the activity windows, and the budget are values of a
/// proposed rule. No promotion record confirms them (section 3).
fn declaration() -> Result<RuleDeclaration, RegistryError> {
    Ok(RuleDeclaration {
        reference: RuleRef {
            id: RuleId::new(WORKTREE_RULE_ID)
                .map_err(|_| RegistryError::Declaration("the rule identity"))?,
            revision: RuleRevisionId::new(WORKTREE_RULE_REVISION)
                .map_err(|_| RegistryError::Declaration("the rule revision"))?,
        },
        owner: RuleOwner {
            producer: "git".to_owned(),
            attribution: OwnerAttribution::ProducerIndex,
        },
        layouts: vec![LayoutSupport {
            layout: WORKTREE_LAYOUT.to_owned(),
            lifecycle: LifecycleState::Proposed,
            hard_links: HardLinkPolicy::Refuse,
        }],
        // The records of the linked worktrees of a repository that the
        // walk finds below a directory that the user names.
        roots: vec![ApprovedRoot {
            base: RootBase::UserSelected,
            relative: LosslessPath::from_bytes(".git/worktrees")
                .map_err(|_| RegistryError::Declaration("a path"))?,
        }],
        retention: Retention {
            age_basis: AgeBasis::FilesystemMetadata,
            minimum_age: Nanoseconds::new(7 * DAY),
        },
        activity: ActivityProtocol {
            checks: vec![ActivityCheck::ProducerProcessAbsent],
            quiescence: Nanoseconds::new(10 * MINUTE),
            evidence_expiry: Nanoseconds::new(30_000_000_000),
        },
        exclusions: RuleExclusions {
            descendants: Vec::new(),
            supported_object_types: vec![FileObjectType::Directory],
            skip_hard_linked: true,
        },
        modes: vec![RuleMode::Inspection, RuleMode::ManualTrash],
        deletion_method: DeletionMethod::ProducerOperation,
        executor: ExecutorRole::User,
        rebuild_cost: RebuildCost::High,
        budget: RuleBudget {
            per_candidate: WorkCharge::new(Bytes::new(50 * GIBIBYTE), EntryCount::new(2_000_000)),
            per_pass: WorkCharge::new(Bytes::new(100 * GIBIBYTE), EntryCount::new(4_000_000)),
            measurement_expiry: Nanoseconds::new(10 * MINUTE),
        },
    })
}

/// The rule `git.linked-worktree`: its checked declaration.
#[derive(Debug, Clone)]
pub struct WorktreeRule {
    rule: Rule,
}

impl WorktreeRule {
    /// Makes the rule with the declaration of this build.
    ///
    /// # Errors
    ///
    /// Returns a [`RegistryError`] when the declaration is not complete.
    pub(crate) fn new() -> Result<Self, RegistryError> {
        let rule: Rule = Checked::new(declaration()?).map_err(RegistryError::Incomplete)?;
        Ok(Self { rule })
    }

    /// The checked declaration of the rule revision.
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The rule with `lifecycle` for its layout, for a fixture test, with
    /// at most [`LifecycleState::ManualActionValidated`]: the rule has no
    /// automatic mode.
    ///
    /// # Errors
    ///
    /// Returns a [`RegistryError`] when the declaration with the state is
    /// not complete.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub(super) fn with_lifecycle(&self, lifecycle: &LifecycleState) -> Result<Self, RegistryError> {
        let manual: LifecycleState = match lifecycle {
            LifecycleState::AutomaticEvictionValidated { evidence } => {
                LifecycleState::ManualActionValidated {
                    evidence: evidence.clone(),
                }
            }
            other => other.clone(),
        };
        Ok(Self {
            rule: super::registry::with_lifecycle(&self.rule, &manual)?,
        })
    }
}
