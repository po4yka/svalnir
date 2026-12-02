//! The mark of a linked worktree that can get a removal plan
//! (`docs/CLEANUP_RULES.md` section 12, "Removal mode"; `docs/INTERFACES.md`
//! section 4, `clean inspect`).
//!
//! The mark is a pure function of the facts of one inspection report, plus
//! one read of the record for the `modules` directory. It makes no plan and
//! runs no query. The use check, the protections of file locations, and the
//! user exclusions of the plan are not in the mark: the plan makes them.

use std::fs;

use serde::Serialize;
use svalnir_core::action::MAX_WORKTREE_ITEMS;

use super::inspect::{Evidence, Landed, WorktreePresence, WorktreeReport, WorktreeVerdict};

/// The mark of one worktree in the report of `clean inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovalMark {
    /// Whether the facts of the inspection permit a plan. `false` when
    /// `refusal` has a code.
    pub available: bool,
    /// Whether the plan needs `--with-work`: the verdict is `has_work` and
    /// the directory is present.
    pub needs_with_work: bool,
    /// The stable name of the refusal, in the sequence of the list of
    /// `docs/CLEANUP_RULES.md` section 12, or `None`.
    pub refusal: Option<&'static str>,
    /// Whether a request of a coding agent can apply the plan: `available`,
    /// the directory present, the verdict `no_work_seen`, and `landed` is
    /// `yes`.
    pub coding_agent: bool,
}

impl Default for RemovalMark {
    /// The mark before the facts are read: no plan, with no reason.
    fn default() -> Self {
        Self {
            available: false,
            needs_with_work: false,
            refusal: None,
            coding_agent: false,
        }
    }
}

impl RemovalMark {
    fn refused(code: &'static str) -> Self {
        Self {
            available: false,
            needs_with_work: false,
            refusal: Some(code),
            coding_agent: false,
        }
    }
}

/// The mark of the worktree of `report`, from its facts.
///
/// The function reads one fact that the report does not have: whether the
/// record has a `modules` directory. An unreadable record gives no
/// `modules` fact, and the plan reads it again.
#[must_use]
pub fn removal_mark(report: &WorktreeReport) -> RemovalMark {
    let present: bool = match report.presence {
        WorktreePresence::Present => true,
        WorktreePresence::Missing => false,
        WorktreePresence::NotMatching => return RemovalMark::refused("worktree_not_matching"),
        WorktreePresence::Excluded => return RemovalMark::refused("excluded_path"),
    };
    if present && report.verdict == WorktreeVerdict::NotKnown {
        return RemovalMark::refused("worktree_work_not_known");
    }
    if report.unique_commits != Evidence::Known(0) {
        return RemovalMark::refused("worktree_commits_on_no_branch");
    }
    if report.locked {
        return RemovalMark::refused("worktree_locked");
    }
    if fs::symlink_metadata(report.record.join("modules")).is_ok() {
        return RemovalMark::refused("worktree_has_modules");
    }
    let has_work: bool = present && report.verdict == WorktreeVerdict::HasWork;
    if has_work && !lists_complete(report) {
        return RemovalMark::refused("worktree_work_list_incomplete");
    }
    let coding_agent: bool = present
        && report.verdict == WorktreeVerdict::NoWorkSeen
        && report.landed == Evidence::Known(Landed::Yes);
    RemovalMark {
        available: true,
        needs_with_work: has_work,
        refusal: None,
        coding_agent,
    }
}

/// Whether the lists of the work items are inside their bound, from the
/// counts of the report.
fn lists_complete(report: &WorktreeReport) -> bool {
    let bound: u64 = u64::try_from(MAX_WORKTREE_ITEMS).unwrap_or(u64::MAX);
    let changed: bool = matches!(&report.changed_files, Evidence::Known(count) if *count <= bound);
    let untracked: bool = matches!(
        &report.untracked_files,
        Evidence::Known(files) if files.count <= bound && !files.more
    );
    changed && untracked
}

/// The short text of a mark for the output of `clean inspect`.
#[must_use]
pub fn removal_mark_label(mark: &RemovalMark) -> String {
    match (mark.refusal, mark.available) {
        (Some(code), _) => format!("no plan: {code}"),
        (None, true) if mark.needs_with_work => "plan: needs --with-work".to_owned(),
        (None, true) if mark.coding_agent => "plan: yes, coding agent: yes".to_owned(),
        _ => "plan: yes".to_owned(),
    }
}
