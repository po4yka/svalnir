//! The removal mode of `git.linked-worktree` (`docs/CLEANUP_RULES.md`
//! section 12, "Removal mode"): the inspection of the one worktree
//! of a plan, its sealed binding, its two file targets, and the checks that
//! the coordinator makes before each step.
//!
//! Each function of this module reads the filesystem and runs the
//! read-only Git queries of [`crate::rules::git`]. None of them moves,
//! changes, or removes a file, and none writes an object or a reference of
//! the repository. The executor moves the targets to the Trash; it runs no
//! Git command.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use svalnir_core::action::{
    FileBinding, FileObjectType, MAX_WORKTREE_ITEMS, WorkCharge, WorktreeBinding, WorktreeCount,
    WorktreeDirectory, WorktreeFact, WorktreeFacts, WorktreeLanded,
    WorktreeVerdict as SealedVerdict, WorktreeWork,
};
use svalnir_core::file::{FileObjectEvidence, LosslessPath};
use svalnir_core::policy::ProtectionFact;
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::rule::RuleRef;

use super::inspect::{
    Evidence, Landed, UntrackedFiles, WorkItems, WorktreeHead, WorktreeHost, WorktreeLimits,
    WorktreePresence, WorktreeReport, WorktreeVerdict,
};
use super::{WORKTREE_LAYOUT, WorktreeRule};
use crate::platform::volume::{MountTable, MountTableSource};
use crate::rules::git::{GitTool, git_file_target};
use crate::rules::projects::UnitRecheck;
use crate::rules::unit::{ObjectKind, RecordRead, lstat, read_record};
use crate::rules::{BoundRoot, bind_root};

/// The check of a worktree step has no evidence in this process.
pub const WORKTREE_RECHECK_UNAVAILABLE: &str = "worktree_recheck_unavailable";

/// The step of the record follows a step of the directory that did not
/// move the directory to the Trash, so the record stays.
pub const WORKTREE_DIRECTORY_NOT_MOVED: &str = "worktree_directory_not_moved";

/// The inspection of the worktree before the first step differs from the
/// sealed binding: an identity, the commit of `HEAD`, a fact, or a list of
/// the work items.
pub const WORKTREE_CHANGED: &str = "worktree_changed";

/// The record before its step differs from the sealed binding: its
/// identity, the commit of its `HEAD`, or the file `locked`.
pub const WORKTREE_RECORD_CHANGED: &str = "worktree_record_changed";

/// No trusted Git executable, so the check is not known.
pub const GIT_UNAVAILABLE: &str = "git_unavailable";

/// The largest record file (`.git`), in bytes.
const MAX_RECORD_BYTES: u64 = 4 * 1024;

/// The largest output of the query of the commit of `HEAD`, in bytes.
const MAX_COMMIT_OUTPUT: usize = 128;

/// The check of a step of a worktree plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorktreeStage {
    /// The step of the directory: the inspection of the worktree again.
    Directory,
    /// The step of the record after the step of the directory: the record
    /// and the commit of its `HEAD`.
    Record,
    /// The one step of a worktree with no directory: the inspection again,
    /// then the record and the commit of its `HEAD`.
    Missing,
}

/// One linked worktree that the user named, inspected for a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeSubject {
    /// The report of the inspection.
    pub report: WorktreeReport,
    /// The binding that a plan seals. `with_work` is `false`; the caller
    /// sets it from its request.
    pub binding: WorktreeBinding,
    /// The Git directory of the repository.
    pub git_dir: PathBuf,
}

/// One file target of a worktree plan, with the root that it is below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeFileTarget {
    /// The binding.
    pub binding: FileBinding,
    /// The root: the directory that contains the target.
    pub root: BoundRoot,
}

/// The fact of `evidence` in the form of a plan.
fn sealed<T, U>(evidence: &Evidence<T>, map: impl Fn(&T) -> U) -> WorktreeFact<U> {
    match evidence {
        Evidence::Known(value) => WorktreeFact::Known(map(value)),
        Evidence::Unknown(reason) => WorktreeFact::Unknown((*reason).to_owned()),
    }
}

fn count(files: &UntrackedFiles) -> WorktreeCount {
    WorktreeCount {
        count: files.count,
        more: files.more,
    }
}

/// The relative paths of a list of the inspection. A name that is not a
/// relative, plain path is left out; the list is then not complete, which
/// the comparison of its length with its fact shows.
fn paths(names: &[Vec<u8>]) -> Vec<LosslessPath> {
    names
        .iter()
        .filter_map(|name| {
            // `ls-files --directory` ends an ignored directory with `/`.
            let name: &[u8] = name.strip_suffix(b"/").unwrap_or(name);
            LosslessPath::from_bytes(name.to_vec()).ok()
        })
        .collect()
}

/// The facts of `report` in the form of a plan, with `modules` for the
/// `modules` directory of the record.
fn facts_of(report: &WorktreeReport, modules: bool) -> WorktreeFacts {
    WorktreeFacts {
        locked: report.locked,
        modules,
        staged_changes: sealed(&report.staged_changes, |value| *value),
        changed_files: sealed(&report.changed_files, |value| *value),
        untracked_files: sealed(&report.untracked_files, count),
        ignored_entries: sealed(&report.ignored_entries, count),
        unique_commits: sealed(&report.unique_commits, |value| *value),
        landed: sealed(&report.landed, |landed| match landed {
            Landed::Yes => WorktreeLanded::Yes,
            Landed::No => WorktreeLanded::No,
        }),
    }
}

/// The commit of the `HEAD` of the record at `record`, from a read-only
/// query. `None` when the query fails or gives no object name.
pub(super) fn head_commit(git: &GitTool, record: &Path) -> Option<String> {
    let arguments: [&OsStr; 4] = [
        OsStr::new("rev-parse"),
        OsStr::new("--verify"),
        OsStr::new("-q"),
        OsStr::new("HEAD"),
    ];
    let output = git.run(record, None, &arguments, MAX_COMMIT_OUTPUT).ok()?;
    if output.code != 0 || output.truncated {
        return None;
    }
    let text: &str = std::str::from_utf8(&output.stdout).ok()?;
    let commit: &str = text.strip_suffix('\n').unwrap_or(text);
    let valid: bool = matches!(commit.len(), 40 | 64)
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    valid.then(|| commit.to_owned())
}

/// The record of the worktree that `path` names, and the directory when
/// `path` is the directory of a worktree. `path` is the directory of a
/// linked worktree, or its record `.git/worktrees/NAME` for a worktree
/// whose directory is absent.
fn locate(path: &Path, principal: Uid) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let path: PathBuf = fs::canonicalize(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "worktree_not_found"
        } else {
            "worktree_not_readable"
        }
    })?;
    let dot_git: PathBuf = path.join(".git");
    match lstat(&dot_git) {
        Ok(found) if found.kind == ObjectKind::Directory => return Err("main_work_tree"),
        Ok(found) if found.kind == ObjectKind::RegularFile => {
            let RecordRead::Read { bytes, .. } = read_record(&dot_git, MAX_RECORD_BYTES, principal)
            else {
                return Err("worktree_not_readable");
            };
            let record: PathBuf = git_file_target(&bytes, &path).ok_or("not_a_worktree")?;
            return Ok((record, Some(path)));
        }
        Ok(_) => return Err("not_a_worktree"),
        Err(_) => {}
    }
    let is_record: bool = path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "worktrees")
        && lstat(&path.join("gitdir")).is_ok();
    if is_record {
        Ok((path, None))
    } else {
        Err("not_a_worktree")
    }
}

impl WorktreeRule {
    /// Inspects the one linked worktree that `path` names, for a plan
    /// (`docs/CLEANUP_RULES.md` section 12, "Removal mode").
    ///
    /// `path` is the directory of a linked worktree, or its record
    /// `.git/worktrees/NAME` for a worktree whose directory is absent. The
    /// main work tree of a repository is never a subject.
    ///
    /// # Errors
    ///
    /// Returns the stable name of the reason that the worktree has no
    /// subject: for example `main_work_tree`, `not_a_worktree`,
    /// `worktree_not_matching`, `excluded_path`, or `git_unavailable`.
    pub fn subject(
        &self,
        host: WorktreeHost<'_>,
        path: &Path,
        limits: WorktreeLimits,
    ) -> Result<WorktreeSubject, &'static str> {
        self.subject_with_mounts(host, path, limits, MountTable::read)
    }

    /// [`WorktreeRule::subject`] with another source of the mount table.
    #[expect(
        clippy::unused_self,
        reason = "the inspection of one worktree is an operation of the rule, as the inspection of its search roots is; it reads no field of the declaration"
    )]
    pub(crate) fn subject_with_mounts(
        &self,
        host: WorktreeHost<'_>,
        path: &Path,
        limits: WorktreeLimits,
        mounts: MountTableSource,
    ) -> Result<WorktreeSubject, &'static str> {
        let principal: Uid = host.principal;
        let git: &GitTool = host.git.map_err(|_| GIT_UNAVAILABLE)?;
        let mounts: MountTable = mounts().map_err(|_| "root_locality_unknown")?;
        let (record, given) = locate(path, principal)?;
        let records: &Path = record.parent().ok_or("not_a_worktree")?;
        let git_dir: &Path = records.parent().ok_or("not_a_worktree")?;
        if records.file_name() != Some(OsStr::new("worktrees"))
            || git_dir.file_name() != Some(OsStr::new(".git"))
        {
            return Err("not_a_worktree");
        }
        let owned_directory = |path: &Path| {
            lstat(path)
                .is_ok_and(|found| found.kind == ObjectKind::Directory && found.owner == principal)
        };
        if !owned_directory(git_dir) || !owned_directory(records) || !owned_directory(&record) {
            return Err("record_not_directory_of_user");
        }
        if host.locations.of_text(git_dir) != ProtectionFact::NotProtected {
            return Err("protected_location");
        }
        let name: String = record
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("not_a_worktree")?
            .to_owned();
        let (report, items): (WorktreeReport, WorkItems) =
            Self::inspect_record(host, name, &record, git_dir, limits, mounts);
        match report.presence {
            WorktreePresence::Present | WorktreePresence::Missing => {}
            WorktreePresence::NotMatching => return Err("worktree_not_matching"),
            WorktreePresence::Excluded => return Err("excluded_path"),
        }
        // The directory that the user named is the directory of the record.
        if let Some(given) = &given {
            let named: Option<PathBuf> = report
                .path
                .as_deref()
                .and_then(|path| fs::canonicalize(path).ok());
            if named.as_ref() != Some(given) || report.presence != WorktreePresence::Present {
                return Err("worktree_not_matching");
            }
        }
        let record_object: FileObjectEvidence =
            lstat(&record).map_err(|_| "worktree_not_readable")?.object;
        let directory: Option<WorktreeDirectory> = match (report.presence, &report.path) {
            (WorktreePresence::Present, Some(path)) => {
                let object = lstat(path).map_err(|_| "worktree_not_readable")?.object;
                let dot_git = lstat(&path.join(".git"))
                    .map_err(|_| "worktree_not_readable")?
                    .object;
                Some(WorktreeDirectory {
                    path: LosslessPath::from_path(path).map_err(|_| "path_not_representable")?,
                    object,
                    dot_git,
                })
            }
            _ => None,
        };
        let head_commit: String = head_commit(git, &record).ok_or("head_not_known")?;
        let binding: WorktreeBinding = WorktreeBinding {
            record: LosslessPath::from_path(&record).map_err(|_| "path_not_representable")?,
            record_object,
            directory,
            head_commit,
            branch: match &report.head {
                WorktreeHead::Branch { name } => Some(name.clone()),
                WorktreeHead::Detached { .. } | WorktreeHead::Unknown => None,
            },
            facts: facts_of(&report, lstat(&record.join("modules")).is_ok()),
            verdict: match report.verdict {
                WorktreeVerdict::HasWork => SealedVerdict::HasWork,
                WorktreeVerdict::NotKnown => SealedVerdict::NotKnown,
                WorktreeVerdict::NoWorkSeen => SealedVerdict::NoWorkSeen,
            },
            work: WorktreeWork {
                changed: paths(&items.changed),
                untracked: paths(&items.untracked),
                // The entries that Git ignores are not in the verdict, and
                // the confirmation gives their count: the list has its first
                // entries only, to its bound.
                ignored: paths(&items.ignored)
                    .into_iter()
                    .take(MAX_WORKTREE_ITEMS)
                    .collect(),
            },
            with_work: false,
        };
        Ok(WorktreeSubject {
            report,
            binding,
            git_dir: git_dir.to_path_buf(),
        })
    }

    /// The check of a step of a worktree plan, immediately before the
    /// step (`docs/CLEANUP_RULES.md` section 12, "Removal mode"):
    ///
    /// - [`WorktreeStage::Directory`]: the inspection of the worktree again
    ///   must give the sealed binding: each identity, the commit of `HEAD`,
    ///   each fact, the verdict, and each list of the work items.
    /// - [`WorktreeStage::Record`]: the record must have its sealed identity,
    ///   no file `locked`, no `modules` directory, and the sealed commit of
    ///   its `HEAD`.
    /// - [`WorktreeStage::Missing`]: the two checks.
    ///
    /// Only [`UnitRecheck::Passed`] permits the step. With no trusted Git,
    /// the check is not known.
    #[must_use]
    pub fn recheck(
        &self,
        host: WorktreeHost<'_>,
        sealed: &WorktreeBinding,
        stage: WorktreeStage,
    ) -> UnitRecheck {
        self.recheck_with_mounts(host, sealed, stage, MountTable::read)
    }

    /// [`WorktreeRule::recheck`] with another source of the mount table.
    pub(crate) fn recheck_with_mounts(
        &self,
        host: WorktreeHost<'_>,
        sealed: &WorktreeBinding,
        stage: WorktreeStage,
        mounts: MountTableSource,
    ) -> UnitRecheck {
        let Ok(git) = host.git else {
            return UnitRecheck::Unknown(GIT_UNAVAILABLE);
        };
        let record: PathBuf = sealed.record.to_path_buf();
        let present: bool = lstat(&record).is_ok();
        if matches!(stage, WorktreeStage::Missing) && !present {
            // The record is gone, for example after `git worktree prune`.
            return UnitRecheck::Absent;
        }
        if matches!(stage, WorktreeStage::Directory | WorktreeStage::Missing) {
            match self.subject_with_mounts(host, &record, WorktreeLimits::default(), mounts) {
                Ok(fresh) => {
                    let mut fresh: WorktreeBinding = fresh.binding;
                    fresh.with_work = sealed.with_work;
                    if &fresh != sealed {
                        return UnitRecheck::Refused(WORKTREE_CHANGED);
                    }
                }
                Err(GIT_UNAVAILABLE) => return UnitRecheck::Unknown(GIT_UNAVAILABLE),
                Err(_) => return UnitRecheck::Refused(WORKTREE_CHANGED),
            }
        }
        if matches!(stage, WorktreeStage::Record | WorktreeStage::Missing) {
            let snapshot = match lstat(&record) {
                Ok(snapshot) => snapshot,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return UnitRecheck::Absent;
                }
                Err(_) => return UnitRecheck::Refused(WORKTREE_RECORD_CHANGED),
            };
            // Only an absent `locked` file and an absent `modules`
            // directory permit the step; an error of another kind refuses.
            let absent = |path: PathBuf| {
                lstat(&path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            };
            let same: bool = snapshot.object == sealed.record_object
                && snapshot.kind == ObjectKind::Directory
                && snapshot.owner == host.principal
                && absent(record.join("locked"))
                && absent(record.join("modules"))
                && head_commit(git, &record).as_deref() == Some(sealed.head_commit.as_str());
            if !same {
                return UnitRecheck::Refused(WORKTREE_RECORD_CHANGED);
            }
        }
        UnitRecheck::Passed
    }
}

impl WorktreeSubject {
    /// The file targets of the plan: the directory of the worktree below
    /// the directory that contains it, when it is present, and the record
    /// below `.git/worktrees`. Each root is bound as it is now; a root path
    /// with a symbolic link is refused, because the executor opens each
    /// component with no following of links.
    ///
    /// # Errors
    ///
    /// Returns the stable name of the reason that a target has no binding.
    pub fn targets(
        &self,
        rule: &RuleRef,
        principal: Uid,
    ) -> Result<(Option<WorktreeFileTarget>, WorktreeFileTarget), &'static str> {
        let directory: Option<WorktreeFileTarget> = match &self.binding.directory {
            Some(directory) => Some(target(
                &directory.path.to_path_buf(),
                directory.object,
                rule,
                principal,
            )?),
            None => None,
        };
        let record: WorktreeFileTarget = target(
            &self.binding.record.to_path_buf(),
            self.binding.record_object,
            rule,
            principal,
        )?;
        Ok((directory, record))
    }
}

/// The file target of the directory at `path`, below its parent.
fn target(
    path: &Path,
    object: FileObjectEvidence,
    rule: &RuleRef,
    principal: Uid,
) -> Result<WorktreeFileTarget, &'static str> {
    let parent: &Path = path.parent().ok_or("path_not_representable")?;
    let name: &OsStr = path.file_name().ok_or("path_not_representable")?;
    if fs::canonicalize(parent).ok().as_deref() != Some(parent) {
        return Err("path_not_canonical");
    }
    let root: BoundRoot = bind_root(parent).map_err(crate::rules::RootProblem::as_str)?;
    let binding: FileBinding = FileBinding {
        restore: None,
        root_id: root.binding.root_id.clone(),
        root_path: LosslessPath::from_path(parent).map_err(|_| "path_not_representable")?,
        root_object: root.object,
        relative_entry: LosslessPath::from_path(Path::new(name))
            .map_err(|_| "path_not_representable")?,
        volume_id: root.binding.volume_id.clone(),
        mount_id: root.binding.mount_id.clone(),
        object_type: FileObjectType::Directory,
        owner: principal,
        object: Some(object),
        rule: Some(rule.clone()),
        layout: Some(WORKTREE_LAYOUT.to_owned()),
        // A move to the Trash walks no tree, so the charge is one item
        // and no bytes; the plan has no reclaim estimate.
        charge: WorkCharge::new(Bytes::ZERO, EntryCount::new(1)),
        tree_digest: None,
        repositories: Vec::new(),
        // A move to the Trash removes no name: the policy of a removal
        // does not apply.
        hard_links: svalnir_core::rule::HardLinkPolicy::Refuse,
    };
    Ok(WorktreeFileTarget { binding, root })
}
