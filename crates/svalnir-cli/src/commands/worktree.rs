//! `clean plan --mode trash --rule git.linked-worktree --worktree PATH`:
//! the manual plan that moves one linked Git worktree to the Trash
//! (`docs/INTERFACES.md` section 4; `docs/CLEANUP_RULES.md` section 12,
//! "Removal mode").
//!
//! The command inspects the worktree again and makes a sealed plan of the
//! class `MoveToTrash` with the directory, then the record, as its
//! targets. It changes no file: `clean apply` applies the plan.

use std::path::PathBuf;

use serde::Serialize;
use svalnir_agent::client::cleanup::{self, ManualPlanInputs, WorktreePlan, WorktreePlanError};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::{DiscoveryHost, ReviewedRules};
use svalnir_core::action::{
    WorktreeBinding, WorktreeFact, WorktreeFacts, WorktreeLanded, WorktreeVerdict,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::PlanId;
use svalnir_core::plan::explain;

use super::clean::{self, PlanView};
use super::plan_store::RootRecord;
use super::session::{self, ActiveConfig, Now};
use super::{CommandFailure, Invocation};
use crate::cli::CleanPlanArgs;
use crate::environment::Environment;
use crate::host::Host;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::put_line;

/// The identity of the rule of the linked Git worktrees.
pub(crate) const WORKTREE_RULE_ID: &str = svalnir_core::action::WORKTREE_RULE_ID;

const WORKTREE_NOTE: &str = "This command changed no file. The plan gives no authority: apply it with `svalnir clean apply --plan PLAN_ID`, which asks for the approval of this plan, inspects the worktree again, and moves nothing when a fact changed. A worktree with work also needs `--with-work` at the apply. Svalnir does not put the items back: move them from the Trash to their source paths.";

/// The confirmation of the plan of one linked worktree: the branch, the
/// facts, the targets in their sequence, and the work, from the sealed
/// binding of the plan.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct WorktreeView {
    /// The directory of the worktree, or `None` for a worktree whose
    /// directory is absent.
    pub(crate) directory: Option<LosslessPath>,
    /// The record `.git/worktrees/NAME`.
    pub(crate) record: LosslessPath,
    /// The local branch, or `None` for a detached `HEAD`.
    pub(crate) branch: Option<String>,
    /// The commit of `HEAD`.
    pub(crate) head_commit: String,
    /// The verdict.
    pub(crate) verdict: WorktreeVerdict,
    /// The facts.
    pub(crate) facts: WorktreeFacts,
    /// Whether the plan was made with `--with-work`.
    pub(crate) with_work: bool,
    /// The changed tracked files, which go to the Trash with the directory.
    pub(crate) changed: Vec<LosslessPath>,
    /// The files that Git does not track, which go to the Trash with the
    /// directory.
    pub(crate) untracked: Vec<LosslessPath>,
    /// The entries that Git ignores, which go to the Trash with the
    /// directory.
    pub(crate) ignored: Vec<LosslessPath>,
    /// Always `false`: staged content that differs from the work tree is
    /// not kept.
    pub(crate) staged_content_kept: bool,
}

impl WorktreeView {
    pub(crate) fn of(binding: &WorktreeBinding) -> Self {
        Self {
            directory: binding
                .directory
                .as_ref()
                .map(|directory| directory.path.clone()),
            record: binding.record.clone(),
            branch: binding.branch.clone(),
            head_commit: binding.head_commit.clone(),
            verdict: binding.verdict,
            facts: binding.facts.clone(),
            with_work: binding.with_work,
            changed: binding.work.changed.clone(),
            untracked: binding.work.untracked.clone(),
            ignored: binding.work.ignored.clone(),
            staged_content_kept: false,
        }
    }

    /// The text of the confirmation. Each list is in full: the
    /// confirmation of a worktree with work lists each item.
    pub(crate) fn render(&self, out: &mut String) {
        let head: String = self.branch.as_ref().map_or_else(
            || format!("detached HEAD at {}", self.head_commit),
            |branch| format!("branch {branch} at {}", self.head_commit),
        );
        let verdict: &str = match self.verdict {
            WorktreeVerdict::HasWork => "has work",
            WorktreeVerdict::NotKnown => "work not known",
            WorktreeVerdict::NoWorkSeen => "no work seen",
        };
        let landed: String = match &self.facts.landed {
            WorktreeFact::Known(WorktreeLanded::Yes) => "yes".to_owned(),
            WorktreeFact::Known(WorktreeLanded::No) => "no".to_owned(),
            WorktreeFact::Unknown(reason) => format!("unknown ({reason})"),
        };
        put_line!(out, "\nWorktree: {head}, {verdict}, landed: {landed}");
        put_line!(out, "Targets, in this sequence:");
        if let Some(directory) = &self.directory {
            put_line!(
                out,
                "  1. The directory {}, to the Trash with each file in it",
                directory.display_label()
            );
            put_line!(
                out,
                "  2. The record {}, to the Trash after the directory",
                self.record.display_label()
            );
        } else {
            put_line!(
                out,
                "  1. The record {} (the directory of the worktree is absent)",
                self.record.display_label()
            );
        }
        if !self.changed.is_empty() || !self.untracked.is_empty() {
            put_line!(
                out,
                "Work that exists only in this worktree; it goes to the Trash with the directory:"
            );
            for path in &self.changed {
                put_line!(out, "  changed    {}", path.display_label());
            }
            for path in &self.untracked {
                put_line!(out, "  untracked  {}", path.display_label());
            }
        }
        let ignored: String = match &self.facts.ignored_entries {
            WorktreeFact::Known(count) if count.more => format!("{} and more", count.count),
            WorktreeFact::Known(count) => count.count.to_string(),
            WorktreeFact::Unknown(reason) => format!("unknown ({reason})"),
        };
        put_line!(
            out,
            "Entries that Git ignores ({ignored}); they go to the Trash with the directory:"
        );
        for path in &self.ignored {
            put_line!(out, "  ignored    {}", path.display_label());
        }
        let listed: u64 = u64::try_from(self.ignored.len()).unwrap_or(u64::MAX);
        if let WorktreeFact::Known(count) = &self.facts.ignored_entries
            && (count.count > listed || count.more)
        {
            out.push_str("  (the list has the first entries only)\n");
        }
        out.push_str("Staged content that differs from the work tree is not kept: the index goes to the Trash with the record, and Git can remove its objects later.\n");
    }
}

/// The error of a worktree that has no plan.
fn worktree_error(error: &WorktreePlanError) -> ErrorBody {
    let code: &'static str = match error {
        WorktreePlanError::Plan(error) => return super::evict::manual_plan_error(error),
        WorktreePlanError::Refused(code) => code,
    };
    let (family, advice): (ErrorFamily, &str) = match code {
        "worktree_has_work" => (
            ErrorFamily::Eligibility,
            "the worktree has work that exists only in it; give `--with-work` to plan it, and read each item of the confirmation",
        ),
        "worktree_commits_on_no_branch" => (
            ErrorFamily::Eligibility,
            "the worktree has a commit that no branch has, or that fact is not known; the Trash does not keep such a commit, so give it a branch first (`git branch NAME COMMIT`)",
        ),
        "worktree_locked" => (
            ErrorFamily::Eligibility,
            "the worktree is locked; Svalnir does not unlock it",
        ),
        "worktree_has_modules" => (
            ErrorFamily::Eligibility,
            "the record has a `modules` directory: a submodule of the worktree can have work that the inspection does not read",
        ),
        "worktree_work_list_incomplete" => (
            ErrorFamily::Limits,
            "a list of the work passed its bound, so the confirmation cannot list each item",
        ),
        "main_work_tree" => (
            ErrorFamily::Eligibility,
            "the path is the main work tree of a repository, which is never a target",
        ),
        "git_unavailable" | "worktree_work_not_known" | "unit_use_unknown" | "head_not_known" => (
            ErrorFamily::Evidence,
            "a fact of the worktree is not known, and an unknown fact is never the absence of work",
        ),
        _ => (
            ErrorFamily::Eligibility,
            "the worktree is not one that a plan can have",
        ),
    };
    ErrorBody::new(
        code,
        family,
        ErrorStage::Admission,
        format!(
            "{advice} ({code}); run `svalnir clean inspect --rule git.linked-worktree` for its facts; the command made no change"
        ),
    )
    .with_fields(&["worktree"])
}

fn option_error(message: &'static str, fields: &'static [&'static str]) -> ErrorBody {
    ErrorBody::new(
        "option_not_accepted",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        message,
    )
    .with_fields(fields)
}

/// The root record of the plan document for a root of a target.
fn root_record(root: &svalnir_agent::rules::BoundRoot) -> Option<RootRecord> {
    Some(RootRecord {
        root_id: root.binding.root_id.clone(),
        path: LosslessPath::from_path(&root.binding.path).ok()?,
        object: root.object,
        volume: root.volume.clone(),
    })
}

/// Whether `arguments` request the plan of a linked Git worktree:
/// `--mode trash --rule git.linked-worktree`.
pub(crate) fn requested(arguments: &CleanPlanArgs) -> bool {
    arguments.mode == crate::cli::CleanMode::Trash
        && arguments.rule.as_deref() == Some(WORKTREE_RULE_ID)
        && arguments.duplicates.is_none()
}

/// The checks of `clean apply` for the uninstall plan of an application
/// ([`super::apps::check_apply`]) and for the plan of a linked Git worktree: a
/// coding agent applies only the plan that [`coding_agent_accepts`] accepts
/// (`docs/CLEANUP_RULES.md` section 12, "Removal mode"), and a plan for a
/// worktree with work needs `--with-work`; `--yes` does not replace it.
///
/// # Errors
///
/// Returns the refusal; a plan with no worktree passes, and so does a plan
/// that was applied before, which is only reported.
pub(crate) fn check_apply(
    plan: &svalnir_core::action::Plan,
    arguments: &crate::cli::CleanApplyArgs,
    applied_before: bool,
) -> Result<(), ErrorBody> {
    // An uninstall plan is never for a coding agent.
    super::apps::check_apply(plan, arguments)?;
    let Some(worktree) = plan.worktree.as_ref().filter(|_| !applied_before) else {
        return Ok(());
    };
    if arguments.coding_agent && (arguments.with_work || !coding_agent_accepts(plan)) {
        return Err(coding_agent_refused(&plan.plan_id));
    }
    if worktree.verdict == WorktreeVerdict::HasWork && !arguments.with_work {
        return Err(work_not_confirmed(&plan.plan_id));
    }
    Ok(())
}

/// The confirmation of the worktree of `plan` for the question of `clean
/// apply`: the branch, the facts, the targets in their sequence, and each
/// item of the work. Empty for a plan with no worktree.
pub(crate) fn question(plan: &svalnir_core::action::Plan) -> String {
    let mut out: String = String::new();
    if let Some(worktree) = &plan.worktree {
        WorktreeView::of(worktree).render(&mut out);
    }
    out
}

pub(crate) fn plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    super::inspect::check_plan_options(arguments)?;
    if arguments.scan.is_some()
        || !arguments.entries.is_empty()
        || arguments.profile.is_some()
        || arguments.include_clear
    {
        return Err(option_error(
            "the plan of a worktree takes `--worktree PATH` and `--with-work` only: its targets come from the rule; the command made no change",
            &["scan", "entry", "profile", "include_clear"],
        )
        .into());
    }
    let Some(worktree) = arguments.worktree.path.as_deref() else {
        return Err(ErrorBody::new(
            "worktree_required",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "`--rule git.linked-worktree` needs `--worktree PATH`: the directory of a linked worktree, or its record `.git/worktrees/NAME` when its directory is absent; the command made no change",
        )
        .with_fields(&["worktree"])
        .into());
    };
    let environment: &Environment = invocation.environment;
    let path: PathBuf = environment.resolve(worktree, &["worktree"])?;
    let registry: ReviewedRules = environment.seams.rule_registry().map_err(|_| {
        ErrorBody::new(
            "rule_registry_unavailable",
            ErrorFamily::Native,
            ErrorStage::Dispatch,
            "the rule registry of this build is not usable; the command made no change",
        )
    })?;
    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let authority = session::read_authority(&journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(&journal, &authority.state)?;
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let discovery_host: DiscoveryHost =
        DiscoveryHost::manual(session::current_uid(), locations.clone(), &config);
    let evidence = environment.seams.discovery_environment();
    let plan_text: String = session::new_id("plan");
    let home: Option<LosslessPath> = locations
        .home_directory()
        .and_then(|home| LosslessPath::from_path(home).ok());
    let principal = session::principal();
    let inputs = ManualPlanInputs {
        plan_text: &plan_text,
        principal: &principal,
        policy_revision: &active.revision.revision_id,
        config: &config,
        clock: &now.clock,
        created_wall: now.wall,
        home_directory: home.as_ref(),
    };
    let planned: WorktreePlan = cleanup::plan_worktree(
        &registry,
        &discovery_host,
        evidence.as_ref(),
        &path,
        arguments.worktree.with_work,
        &inputs,
    )
    .map_err(|error| worktree_error(&error))?;
    let roots: Vec<RootRecord> = planned.roots.iter().filter_map(root_record).collect();
    clean::store_plan(&mut journal, environment, &planned.outcome, roots.clone())?;
    let view = PlanView {
        scan_id: None,
        explanation: explain(&planned.outcome, &now.clock),
        stale_entries: Vec::new(),
        operation_id: None,
        cleanup_roots: roots.into_iter().map(|root| root.path).collect(),
        has_plan_document: true,
        plan_document: "used",
        discovery: None,
        owner: None,
        repository_warnings: Vec::new(),
        worktree: planned
            .outcome
            .plan
            .as_ref()
            .and_then(|plan| plan.worktree.as_ref())
            .map(WorktreeView::of),
        duplicates: None,
        note: WORKTREE_NOTE,
    };
    invocation.emit(Kind::Report, &view, PlanView::render)?;
    Ok(ExitStatus::Success)
}

/// Whether a request of a coding agent can apply the worktree plan of
/// `plan`: the plan has two targets (the directory, then the record), the
/// sealed verdict is `no_work_seen`, and the sealed fact "landed" is `yes`
/// (`docs/CLEANUP_RULES.md` section 12, "Removal mode"). A plan with no
/// worktree gives `false`. The other limits of a coding agent stay.
pub(crate) fn coding_agent_accepts(plan: &svalnir_core::action::Plan) -> bool {
    plan.worktree.as_ref().is_some_and(|worktree| {
        plan.targets.len() == 2
            && worktree.directory.is_some()
            && !worktree.with_work
            && worktree.verdict == WorktreeVerdict::NoWorkSeen
            && worktree.facts.landed == WorktreeFact::Known(WorktreeLanded::Yes)
    })
}

/// The refusal of a worktree plan for a coding agent: a request of a coding
/// agent applies only a plan with two targets, the verdict `no_work_seen`,
/// and `landed` `yes`, so the general rule `coding_agent_repository_target`
/// applies to each other worktree plan.
pub(crate) fn coding_agent_refused(plan_id: &PlanId) -> ErrorBody {
    ErrorBody::new(
        "coding_agent_repository_target",
        ErrorFamily::Eligibility,
        ErrorStage::Admission,
        "a coding agent applies the plan of a linked Git worktree only when the plan has the directory and the record as targets, the verdict is `no_work_seen`, and `landed` is `yes`; a person applies this plan with `svalnir clean apply`; the command made no change",
    )
    .with_fields(&["plan"])
    .with_plan(plan_id.as_str())
}

/// The refusal of the apply of a plan for a worktree with work with no
/// `--with-work`.
pub(crate) fn work_not_confirmed(plan_id: &PlanId) -> ErrorBody {
    ErrorBody::new(
        "worktree_work_not_confirmed",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        "the worktree of the plan has work that exists only in it: read each item with `svalnir clean show --plan PLAN_ID`, then give `--with-work`; `--yes` does not replace it; the command made no change",
    )
    .with_fields(&["with_work"])
    .with_plan(plan_id.as_str())
}
