//! The manual cleanup of one reviewed rule: the inspection of each rule,
//! the options of a plan, the sealed plan that the confirmation shows, and
//! the open plan dialog.
//!
//! The client makes a plan and shows it; nothing is recorded until the
//! user confirms it. The confirmed plan goes to the agent through the queue
//! of the journal, as a stop does ([`super::Action::Clean`]). A released
//! build has each rule in the lifecycle state `proposed`, so each plan is
//! refused with `rule_mode_not_validated` before a directory is read.

use super::ActionState;
use crate::data::model::{Measured, OperationPhase};
use std::{collections::HashMap, sync::Arc, time::SystemTime};
use svalnir_agent::scan::CancellationToken;
use svalnir_core::action::Plan;
use svalnir_core::file::LosslessPath;

/// The most units of one rule that an inspection keeps for the view.
pub const UNIT_LIMIT: usize = 32;

/// The most targets and left-out entries that a proposal keeps for the
/// view. The sealed plan binds each target; the view names how many more
/// there are.
pub const TARGET_LIMIT: usize = 200;

/// The minimum sizes that the `min-size` option offers, in bytes. `None`
/// is no minimum.
pub const MIN_SIZES: [(Option<u64>, &str); 3] = [
    (None, "Any size"),
    (Some(100 * 1024 * 1024), "100 MiB or more"),
    (Some(1024 * 1024 * 1024), "1 GiB or more"),
];

/// The family of a rule, for the label of its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFamily {
    /// A dependency directory of a project.
    Project,
    /// A package or build cache of a producer.
    Cache,
    /// The owner operation of a producer: its own cleanup command.
    Owner,
    /// A clear rule: the contents of a cache directory of a producer that
    /// has no safe cleanup command.
    Clear,
    /// A linked Git worktree.
    Worktree,
    /// The derived data of Xcode.
    Xcode,
    Temporary,
}

impl RuleFamily {
    /// The label of the family.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Project => "Project",
            Self::Cache => "Cache",
            Self::Owner => "Owner command",
            Self::Clear => "Clear cache",
            Self::Worktree => "Worktree",
            Self::Xcode => "Xcode",
            Self::Temporary => "Svalnir temporary files",
        }
    }
}

/// The plan that a rule offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanKind {
    /// The permanent eviction of the candidates of the rule
    /// (`clean plan --mode evict`).
    Evict,
    /// The fixed command of the producer on its measured scope
    /// (`clean plan --mode owner`).
    Owner,
    /// A move to the Trash of entries of a saved scan that the user selected
    /// (`clean plan --mode trash --scan SCAN_ID --entry PATH`). The window
    /// offers no `permanent` plan of scan entries.
    Trash,
    /// The move of one linked Git worktree and its record to the Trash
    /// (`clean plan --mode trash --rule git.linked-worktree --worktree
    /// PATH`, `docs/CLEANUP_RULES.md` section 12, "Removal mode").
    Worktree,
}

impl PlanKind {
    /// The mode name of the CLI.
    #[must_use]
    pub const fn mode(self) -> &'static str {
        match self {
            Self::Evict => "evict",
            Self::Owner => "owner",
            Self::Trash | Self::Worktree => "trash",
        }
    }
}

/// One root of an inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRow {
    /// The path, or the text that says that it is not resolved.
    pub path: String,
    /// The result: `examined`, `absent`, or the reason of a refusal.
    pub state: String,
}

/// The kind of the size of a unit. No size is a reclaim figure unless it
/// says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeKind {
    /// The allocated bytes that no file outside the unit shares.
    PrivateAllocated,
    /// The allocated bytes, an upper estimate: clones and snapshots can
    /// share them.
    AllocatedUpperBound,
    /// The allocated bytes. The rule gives no reclaim figure: the data can
    /// share blocks with projects or with clones.
    AllocatedNotReclaim,
    /// The allocated bytes of the whole cache, of which the producer
    /// removes only a part.
    WholeCache,
}

impl SizeKind {
    /// The caption after the size.
    #[must_use]
    pub const fn caption(self) -> &'static str {
        match self {
            Self::PrivateAllocated => "private allocated",
            Self::AllocatedUpperBound => "allocated, upper estimate",
            Self::AllocatedNotReclaim => "allocated, not a reclaim figure",
            Self::WholeCache => "whole cache, not a reclaim figure",
        }
    }
}

/// One unit of an inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRow {
    /// The path of the unit.
    pub path: String,
    /// The measured size, when the unit was measured.
    pub size: Option<u64>,
    /// What the size is.
    pub size_kind: SizeKind,
    /// Whether the measurement is not complete.
    pub partial: bool,
    /// Why the unit is not a candidate now, as the stable names of the
    /// rule. `None` when the inspection found no reason.
    pub reason: Option<String>,
    /// The exact path text for an exclusion: the path when it is absolute
    /// and valid UTF-8, so that the configuration names this unit. `None`:
    /// the unit has no "Exclude" control.
    pub exclude_path: Option<String>,
    /// For a linked worktree: whether the facts of the inspection permit a
    /// removal plan. `None` for each other unit.
    pub worktree: Option<WorktreeMark>,
    /// The facts of the unit for the cleanup browser.
    pub facts: UnitFacts,
}

impl UnitRow {
    #[must_use]
    pub const fn counts_for_reclaim(&self) -> bool {
        self.reason.is_none()
            && !self.partial
            && matches!(
                self.size_kind,
                SizeKind::PrivateAllocated | SizeKind::AllocatedUpperBound
            )
    }
}

/// The facts of one unit for the cleanup browser (`DESIGN.md`, "Cleanup
/// browser"). A fact that the inspection does not give is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitFacts {
    /// The layout of the unit.
    pub layout: Option<String>,
    /// The project directory of the unit.
    pub project: Option<String>,
    /// The class of regret (`docs/CLEANUP_RULES.md` section 13).
    pub class: Option<svalnir_core::rule::regret::RegretClass>,
    /// The newest activity of the project, when a source gave a time.
    pub last_activity: Option<SystemTime>,
}

/// Gives each unit of `snapshot` with no class the class of its rule: the
/// regeneration of the rule and, for the orphan layout of Xcode, an orphan.
/// A unit of a project already has the class of its project state.
pub fn assign_classes(
    snapshot: &mut CleanupSnapshot,
    registry: &svalnir_agent::rules::ReviewedRules,
) {
    use svalnir_agent::rules::regret::{project_fact, regeneration};
    use svalnir_core::rule::regret::{ProjectFact, RegretFacts, regret_class};
    for rule in &mut snapshot.rules {
        let regeneration = regeneration(registry, &rule.rule);
        for unit in &mut rule.units {
            if unit.facts.class.is_none() {
                let layout: &str = unit.facts.layout.as_deref().unwrap_or_default();
                unit.facts.class = Some(regret_class(&RegretFacts {
                    regeneration,
                    project: project_fact(&rule.rule, layout, ProjectFact::NoProject),
                }));
            }
        }
    }
}

/// The removal mark of one worktree of the inspection, from
/// `svalnir_agent::rules::worktrees::removal_mark`. The plan makes the use
/// check and the protections again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeMark {
    /// Whether the facts permit a plan.
    pub available: bool,
    /// Whether the worktree has work, so that the plan needs the explicit
    /// choice and the second confirmation.
    pub needs_with_work: bool,
    /// The stable code of the first refusal, when there is one.
    pub refusal: Option<String>,
    /// The path that a plan names: the directory of the worktree when it is
    /// present, else its record `.git/worktrees/NAME`, as
    /// `clean plan --worktree` takes it.
    pub plan_path: std::path::PathBuf,
}

/// The path that a worktree plan names: the directory when it is present,
/// else the record. `None` when the directory is present and has no path.
#[must_use]
pub fn worktree_plan_path(
    present: bool,
    directory: Option<&std::path::Path>,
    record: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if present {
        directory.map(std::path::Path::to_path_buf)
    } else {
        Some(record.to_path_buf())
    }
}

/// The worktree of a [`PlanKind::Worktree`] plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeSelection {
    /// The directory of the worktree, or its record when the directory is
    /// absent.
    pub path: std::path::PathBuf,
    /// The explicit choice for a worktree with work (`--with-work`).
    pub with_work: bool,
}

/// What the confirmation of a worktree plan shows: the branch, the facts,
/// the work items, and where the work stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeConfirmation {
    /// The branch, or the detached commit.
    pub branch: String,
    /// The verdict: `no_work_seen` or `has_work`.
    pub verdict: String,
    /// Each fact as one line, for example "Landed: yes".
    pub facts: Vec<String>,
    /// The changed tracked files, relative to the worktree.
    pub changed: Vec<String>,
    /// The files that Git does not track and does not ignore.
    pub untracked: Vec<String>,
    /// The number of the entries that Git ignores.
    pub ignored: usize,
    /// Whether the plan is for a worktree with work: its apply needs the
    /// second confirmation.
    pub with_work: bool,
}

/// Where the work of a worktree stays after the two transfers
/// (`docs/CLEANUP_RULES.md` section 12, "Removal mode").
pub const WORKTREE_KEPT: &str = "The directory of the worktree goes to the Trash first, then its record in the repository. The Trash keeps the files of the work tree: the changed files, the files that Git does not track, and the entries that Git ignores. Staged content that differs from the work tree is not kept. A commit that no branch has is not kept either, so such a worktree gets no plan. Svalnir does not put the items back; you can move them from the Trash.";

/// The exact path text of `path` for an exclusion: `None` for a path that
/// is not absolute or not valid UTF-8, whose display text would name a
/// different path.
#[must_use]
pub fn exclusion_path(path: Option<&std::path::Path>) -> Option<String> {
    path.filter(|path| path.is_absolute())
        .and_then(std::path::Path::to_str)
        .map(str::to_owned)
}

/// The owner command of a rule: the facts of its inspection or of its
/// sealed plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerFacts {
    /// `prune` or `clear`.
    pub kind: String,
    /// The exact command: the executable and its arguments.
    pub command: String,
    /// The only entries of the environment of the command, `NAME=value`.
    pub environment: Vec<String>,
    /// The expected effect statement of the rule.
    pub effect: String,
    /// The consequence of the command.
    pub consequence: String,
    /// The scope root.
    pub scope: String,
}

/// The inspection of one rule. The inspection makes no plan and removes
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleInspection {
    /// The rule identity.
    pub rule: String,
    /// The rule revision.
    pub revision: String,
    /// The family of the rule.
    pub family: RuleFamily,
    /// The producer.
    pub producer: String,
    /// The lifecycle state of the layouts of the rule, for example
    /// `proposed`.
    pub lifecycle: String,
    /// Each layout of the rule with its lifecycle state.
    pub layouts: Vec<(String, String)>,
    /// The plan that the rule offers. `None`: inspection only.
    pub plan: Option<PlanKind>,
    /// Whether the lifecycle state permits the manual plan of the rule.
    pub permits_plan: bool,
    /// Whether a plan needs the explicit consent to a `clear` command.
    pub needs_clear: bool,
    /// Whether the plan takes the project options: include the active
    /// projects, and the minimum size.
    pub project_options: bool,
    /// The roots of the inspection.
    pub roots: Vec<RootRow>,
    /// The units, at most [`UNIT_LIMIT`].
    pub units: Vec<UnitRow>,
    /// The number of units that are not in `units`.
    pub units_omitted: usize,
    /// The owner command, for a rule that has one.
    pub owner: Option<OwnerFacts>,
    /// Facts of the rule for the user, for example what a clear rule
    /// keeps.
    pub notes: Vec<String>,
    /// Why the inspection is not complete or did not run.
    pub problem: Option<String>,
}

impl RuleInspection {
    /// The reclaim figure of the rule for the reclaim chart: the sum of the
    /// estimates of its listed units with no reason, of the kinds "private
    /// allocated" and "allocated, upper estimate". `None` when no listed
    /// unit has such a figure, or the sum is 0: the rule then has no tile.
    #[must_use]
    pub fn reclaim_figure(&self) -> Option<u64> {
        if self.problem.is_some() {
            return None;
        }
        let figures = self.units.iter().filter(|unit| unit.counts_for_reclaim());
        let sum: u64 = figures
            .filter_map(|unit| unit.size)
            .fold(0_u64, u64::saturating_add);
        (sum > 0).then_some(sum)
    }

    /// Why the tile of the rule is dim: the lifecycle state does not permit
    /// a plan of the rule in this build. `None` for a rule that permits it.
    #[must_use]
    pub fn dim_reason(&self) -> Option<String> {
        (!self.permits_plan).then(|| {
            format!(
                "Lifecycle state {}: this build makes no plan of this rule.",
                self.lifecycle
            )
        })
    }
}

/// The rules of `snapshot` that have a tile in the reclaim chart, with
/// their figure, in the order of the snapshot.
#[must_use]
pub fn chart_rules(snapshot: &CleanupSnapshot) -> Vec<(&RuleInspection, u64)> {
    snapshot
        .rules
        .iter()
        .filter_map(|rule| rule.reclaim_figure().map(|figure| (rule, figure)))
        .collect()
}

/// The inspections of the rules of this build, and when they were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupSnapshot {
    /// One inspection for each rule, in the order of the registry.
    pub rules: Vec<RuleInspection>,
    /// The wall-clock time of the read.
    pub captured_at: SystemTime,
    pub projects: Option<svalnir_agent::rules::projects_view::ProjectsView>,
}

/// The options of the plan of one rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupOptions {
    /// Also select the units of a project whose activity state is
    /// `active` (`--include-active`). A busy project is never selected.
    pub include_active: bool,
    /// Also select a distinctive directory with no project marker of a
    /// layout that permits it (`--allow-unmarked`). A manual plan only.
    pub allow_unmarked: bool,
    /// Leave out each candidate whose estimate is smaller (`--min-size`).
    pub min_size: Option<u64>,
    /// The consent to a `clear` command (`--include-clear`).
    pub include_clear: bool,
}

/// The request of a plan for one rule.
#[derive(Debug, Clone)]
pub struct CleanupRequest {
    /// The rule.
    pub rule: String,
    /// The plan of the rule.
    pub kind: PlanKind,
    /// The options.
    pub options: CleanupOptions,
    /// Stops the discovery and the measurement of the plan: the window
    /// cancels it when the dialog closes or a newer request replaces it.
    pub cancel: CancellationToken,
    /// The saved scan and its selected entries of a [`PlanKind::Trash`]
    /// plan. `None` for a plan of a rule.
    pub selection: Option<TrashSelection>,
    /// The worktree of a [`PlanKind::Worktree`] plan. `None` for each other
    /// plan.
    pub worktree: Option<WorktreeSelection>,
}

/// The key of the Trash plan of scan entries in the plan dialog and in the
/// state lines, in place of a rule identity.
pub const TRASH_PLAN: &str = "scan-entries";

/// The statement of the estimate of a Trash plan: a move to the Trash is
/// not reclaimed capacity (`DESIGN.md` §7, "Wording and placement").
pub const TRASH_STATEMENT: &str = "A move to the Trash reclaims no capacity: the Trash keeps the bytes until it is emptied, so the plan has no reclaim estimate.";

/// The warning of a selected entry that holds a Git repository, or whose
/// repository check is not complete (`code` is the stable reason).
#[must_use]
pub fn repository_warning(entry: &str, code: &str, path: Option<&str>) -> String {
    match code {
        "nested_repository" => format!(
            "{entry} holds a Git repository{}. A move to the Trash takes its uncommitted work and its commits with it.",
            path.map_or_else(String::new, |path| format!(" at {path}"))
        ),
        other => format!(
            "{entry}: the check for a Git repository is not complete ({other}), so it can hold one."
        ),
    }
}

pub const DUPLICATES_PLAN: &str = "duplicate-copies";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrashSource {
    Scan(String),
    Duplicates(String),
}

impl TrashSource {
    #[must_use]
    pub const fn plan_key(&self) -> &'static str {
        match self {
            Self::Scan(_) => TRASH_PLAN,
            Self::Duplicates(_) => DUPLICATES_PLAN,
        }
    }
}

/// The entries of a saved scan or duplicate result that the user selected for a Trash plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashSelection {
    /// The saved scan or duplicate result.
    pub source: TrashSource,
    /// The selected entries, as the paths of the record.
    pub entries: Vec<std::path::PathBuf>,
}

/// Why the control that makes a plan is off, as one sentence. `None`: the
/// control is on. The agent and the plan builder check each condition
/// again; this is the explanation of the control, not the authorization.
#[must_use]
pub fn plan_gate(inspection: &RuleInspection, options: &CleanupOptions) -> Option<&'static str> {
    if inspection.plan.is_none() {
        return Some(
            "This rule has the inspection mode only in this build, so it has no plan here.",
        );
    }
    if inspection.needs_clear && !options.include_clear {
        return Some(
            "This rule clears a cache, also data that a project uses now. Check the consent above to make a plan.",
        );
    }
    None
}

/// One target of a proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupTarget {
    /// The path that the sealed plan binds.
    pub path: String,
    /// The estimate of reclaimable bytes, when the plan has one.
    pub estimate: Option<u64>,
}

/// The sealed plan of one rule, made from one discovery, with what the
/// confirmation shows. Nothing is recorded until the user confirms it.
#[derive(Debug, Clone)]
pub struct CleanupProposal {
    /// The rule.
    pub rule: String,
    /// The plan of the rule.
    pub kind: PlanKind,
    /// The plan identity, when a plan was made.
    pub plan_id: Option<String>,
    /// The content digest of the sealed plan, when a plan was made: the
    /// value that `clean apply --digest` and the `apply` tool of
    /// `svalnir mcp` take.
    pub digest: Option<String>,
    /// The targets, at most [`TARGET_LIMIT`].
    pub targets: Vec<CleanupTarget>,
    /// The number of targets of the plan.
    pub target_count: usize,
    /// The estimated reclaimable bytes of the plan, when known.
    pub estimate: Option<u64>,
    /// The statement of the plan builder about the estimate.
    pub estimate_statement: String,
    /// The entries that the plan leaves out, with the reasons, at most
    /// [`TARGET_LIMIT`].
    pub omitted: Vec<(String, String)>,
    /// The number of entries that the plan leaves out.
    pub omitted_count: usize,
    /// The warnings, for example that a unit holds a Git repository.
    pub warnings: Vec<String>,
    /// The owner command that the plan binds.
    pub owner: Option<OwnerFacts>,
    /// The consequence statement of the plan builder.
    pub consequence: String,
    /// Whether the plan removes data permanently.
    pub permanent: bool,
    /// Whether the plan clears a cache: it also removes data that a
    /// project uses now, with the consent of the user.
    pub clear: bool,
    /// The wall-clock time at which the plan expires.
    pub expires_at: SystemTime,
    /// The sealed plan. `None` for a fixture, and for a plan with no
    /// target.
    pub plan: Option<Arc<Plan>>,
    /// The confirmation of a [`PlanKind::Worktree`] plan.
    pub worktree: Option<WorktreeConfirmation>,
}

impl CleanupProposal {
    /// Whether the plan expired at `now`.
    #[must_use]
    pub fn expired(&self, now: SystemTime) -> bool {
        now >= self.expires_at
    }

    /// Whether the plan has a target, so that it can be applied.
    #[must_use]
    pub const fn has_targets(&self) -> bool {
        self.target_count > 0
    }
}

/// The plan of the dialog that is open.
#[derive(Debug, Clone)]
pub enum CleanupDraft {
    /// The client reads the rule and makes the plan.
    Preparing,
    /// The plan is ready for the confirmation.
    Ready(Arc<CleanupProposal>),
    /// No plan was made.
    Failed(ActionState),
}

/// The options of each rule, and the plan dialog that is open.
#[derive(Debug, Default)]
pub struct CleanupBook {
    options: HashMap<String, CleanupOptions>,
    /// The rule that a tile of the reclaim chart selected.
    pub selected: Option<String>,
    /// The plan dialog: the rule and its plan.
    pub dialog: Option<(String, CleanupDraft)>,
    /// The number of the latest preparation. A result of an earlier
    /// preparation is not kept.
    request: u64,
    /// The cancellation of the latest preparation.
    cancel: Option<CancellationToken>,
    /// The second confirmation of a worktree plan with work: the user
    /// checked that the listed work goes to the Trash. Each new plan and
    /// each close clears it.
    pub work_confirmed: bool,
    /// The worktree of the next worktree plan of the window (`WT-03`).
    pub worktree: Option<WorktreeSelection>,
    /// The state of the cleanup browser.
    pub browser: super::browser::BrowserState,
    /// The approval queue of the plans of several rules (`CLN-09`).
    pub queue: super::queue::CleanupQueue,
    /// Whether an inspection was shown: a later one lays out the reclaim
    /// chart again and clears its removal marks.
    shown: bool,
    /// The removal of each rule whose cleanup operation runs or ended after
    /// the inspection (`DESIGN.md` §6, "Removal"), until a later inspection.
    removals: HashMap<String, Removal>,
}

/// The share of the targets of a cleanup operation whose removal the
/// executor verified, from the target results that the journal has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removal {
    /// The targets with a verified removal.
    pub verified: usize,
    /// The targets of the plan.
    pub targets: usize,
}

impl Removal {
    /// The fill of the tile of the rule: the share of its targets with no
    /// verified removal, `0.0..=1.0`. A plan with no target fills the tile.
    #[must_use]
    pub fn fill(self) -> f32 {
        if self.targets == 0 {
            return 1.0;
        }
        let left: usize = self.targets.saturating_sub(self.verified.min(self.targets));
        #[expect(
            clippy::cast_precision_loss,
            reason = "a target count of a plan is at most a few hundred"
        )]
        let share: f32 = left as f32 / self.targets as f32;
        share.clamp(0.0, 1.0)
    }

    /// The text of the share, for example "2 of 3 targets removed".
    #[must_use]
    pub fn text(self) -> String {
        format!("{} of {} targets removed", self.verified, self.targets)
    }
}

impl CleanupBook {
    /// Records the removal of the operation of `rule`. A later reading of
    /// one operation replaces an earlier one.
    pub fn set_removal(&mut self, rule: &str, removal: Removal) {
        self.removals.insert(rule.to_owned(), removal);
    }

    /// The removal of `rule`, when its operation runs or ended after the
    /// inspection.
    #[must_use]
    pub fn removal(&self, rule: &str) -> Option<Removal> {
        self.removals.get(rule).copied()
    }

    /// A later inspection lays out the chart again: it forgets each
    /// removal.
    pub fn clear_removals(&mut self) {
        self.removals.clear();
    }

    /// Records that an inspection is shown. An inspection that follows a
    /// shown one, also after a failed one, lays out the chart again and
    /// clears the removal marks; the first one keeps them.
    pub fn inspection_shown(&mut self) {
        if self.shown {
            self.clear_removals();
        }
        self.shown = true;
    }

    /// The options of `rule`.
    #[must_use]
    pub fn options(&self, rule: &str) -> CleanupOptions {
        self.options.get(rule).copied().unwrap_or_default()
    }

    /// Sets the options of `rule`.
    pub fn set_options(&mut self, rule: &str, options: CleanupOptions) {
        self.options.insert(rule.to_owned(), options);
    }

    /// Starts a new preparation: cancels the one before it and gives the
    /// number and the cancellation of the new one.
    fn next(&mut self) -> (u64, CancellationToken) {
        if let Some(earlier) = self.cancel.take() {
            earlier.cancel();
        }
        let cancel: CancellationToken = CancellationToken::new();
        self.cancel = Some(cancel.clone());
        self.request = self.request.wrapping_add(1);
        self.work_confirmed = false;
        (self.request, cancel)
    }

    /// Opens the plan dialog of `rule` with a plan that is being made, and
    /// gives the number and the cancellation of this preparation. Gives
    /// `None` and changes nothing while a plan dialog is open: the window
    /// has at most one plan confirmation.
    pub fn open(&mut self, rule: &str) -> Option<(u64, CancellationToken)> {
        if self.dialog.is_some() {
            return None;
        }
        self.dialog = Some((rule.to_owned(), CleanupDraft::Preparing));
        Some(self.next())
    }

    /// Makes a new plan in the open dialog of `rule`, and cancels the
    /// preparation before it. Gives `None` when no dialog of `rule` is
    /// open.
    pub fn renew(&mut self, rule: &str) -> Option<(u64, CancellationToken)> {
        match &mut self.dialog {
            Some((open, draft)) if open == rule => {
                *draft = CleanupDraft::Preparing;
                Some(self.next())
            }
            _ => None,
        }
    }

    /// The rule whose plan dialog is open.
    #[must_use]
    pub fn open_rule(&self) -> Option<&str> {
        self.dialog.as_ref().map(|(rule, _)| rule.as_str())
    }

    /// Records the plan of the preparation `request`. Returns `false` and
    /// keeps nothing when the dialog closed or a later preparation started.
    pub fn finish(&mut self, request: u64, draft: CleanupDraft) -> bool {
        if request != self.request {
            return false;
        }
        match &mut self.dialog {
            Some((_, open)) => {
                *open = draft;
                true
            }
            None => false,
        }
    }

    /// Closes the plan dialog. A preparation that runs is cancelled and
    /// keeps no result.
    pub fn close(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.request = self.request.wrapping_add(1);
        self.dialog = None;
        self.work_confirmed = false;
    }
}

/// The text of a byte count with a binary unit, for example "1.5 GiB".
#[must_use]
pub fn bytes_label(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut value: u64 = bytes;
    let mut rest: u64 = 0;
    let mut unit: usize = 0;
    while value >= 1024 && unit + 1 < UNITS.len() {
        rest = value % 1024;
        value /= 1024;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} bytes");
    }
    // One decimal, rounded down, so that a size is never shown larger
    // than it is.
    let tenth: u64 = rest * 10 / 1024;
    format!("{value}.{tenth} {}", UNITS[unit])
}

/// The result of a cleanup operation with a final record, for the outcome
/// line of its rule (`DESIGN.md` §6, "Outcome line"). Two figures with two
/// labels: the removal that the executor verified, and the observed change
/// of the available capacity. Neither is the estimate of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupOutcome {
    /// The number of targets of the operation.
    pub targets: usize,
    /// The number of targets whose effect the executor verified.
    pub verified_targets: usize,
    pub removed_bytes: Option<u64>,
    /// The private allocated bytes of the scope of an owner command,
    /// measured before and after the command.
    pub scope: Option<(Measured<u64>, Measured<u64>)>,
    pub capacity: Vec<crate::data::records::CapacityReading>,
    /// Whether the plan moved its targets to the Trash. A Trash transfer is
    /// not reclaimed capacity, so the line says "Moved to the Trash".
    pub to_trash: bool,
    pub work_exact: bool,
}

/// The signed text of the change from `before` to `after`, for example
/// "+1.5 GiB" or "\u{2212}200.0 MiB".
#[must_use]
pub fn change_label(before: u64, after: u64) -> String {
    if after >= before {
        format!("+{}", bytes_label(after - before))
    } else {
        format!("\u{2212}{}", bytes_label(before - after))
    }
}

fn pair_text(name: &str, pair: &(Measured<u64>, Measured<u64>)) -> String {
    match pair {
        (Measured::Value(before), Measured::Value(after)) => format!(
            "{name}: {} ({} before, {} after)",
            change_label(*before, *after),
            bytes_label(*before),
            bytes_label(*after)
        ),
        (Measured::Unavailable(reason), _) | (_, Measured::Unavailable(reason)) => {
            format!("{name}: not measured ({reason})")
        }
    }
}

impl CleanupOutcome {
    /// The label and the value of the removal that the executor verified.
    #[must_use]
    pub fn removed_text(&self) -> String {
        let counted: String = format!("{} of {} targets", self.verified_targets, self.targets);
        if self.to_trash {
            // A move to the Trash is not reclaimed capacity (`DESIGN.md` §7).
            return match self.removed_bytes {
                Some(bytes) => format!(
                    "Moved to the Trash, verified by the executor: {} in {counted} (the sealed size of each target; the Trash keeps the bytes until it is emptied)",
                    bytes_label(bytes)
                ),
                None => format!("Moved to the Trash, verified by the executor: {counted}"),
            };
        }
        match (&self.scope, self.removed_bytes) {
            (Some(scope), _) => pair_text("Scope of the command, private allocated", scope),
            (None, Some(bytes)) => format!(
                "Removed, {counted} verified. Allocated size estimate: {}{}",
                if self.work_exact { "" } else { "at least " },
                bytes_label(bytes)
            ),
            (None, None) => format!("Removed, verified by the executor: {counted}"),
        }
    }

    /// The label and the value of the observed capacity change.
    #[must_use]
    pub fn capacity_text(&self) -> String {
        if self.capacity.is_empty() {
            return "Observed capacity change: the journal has no observation".to_owned();
        }
        self.capacity
            .iter()
            .map(|reading| {
                let label = reading.sample_label();
                let text = match (&reading.before, &reading.after, reading.delta) {
                    (Measured::Value(_), Measured::Value(_), None) => {
                        "Observed capacity change: not comparable".to_owned()
                    }
                    _ => pair_text(
                        "Observed capacity change",
                        &(reading.before.clone(), reading.after.clone()),
                    ),
                };
                format!("{text} on {label}")
            })
            .collect::<Vec<_>>()
            .join(". ")
    }

    pub fn awaiting_capacity(&self) -> bool {
        self.capacity
            .iter()
            .any(|reading| reading.sample.state == svalnir_core::action::AfterSampleState::Pending)
    }

    /// The capacity shortfall hint (`docs/ACTION_CONTRACTS.md` section 9,
    /// "Capacity shortfall hint"): a hint when the observed change is less
    /// than a quarter of the removed bytes. The window reads no snapshot
    /// list, so the snapshots are not known. A move to the Trash and an
    /// owner command have no hint.
    #[must_use]
    pub fn shortfall_hint(&self) -> Option<String> {
        use svalnir_core::action::{
            AfterSampleState, ShortfallCause, SnapshotEvidence, capacity_shortfall,
        };
        use svalnir_core::quantity::{ByteDelta, Bytes};
        if self.to_trash || self.scope.is_some() {
            return None;
        }
        if self.capacity.is_empty() || self.awaiting_capacity() {
            return None;
        }
        let change = self
            .capacity
            .iter()
            .try_fold(0i128, |sum, reading| sum.checked_add(reading.delta?))
            .and_then(|delta| ByteDelta::new(delta).ok());
        let hint = capacity_shortfall(
            Bytes::new(self.removed_bytes?),
            change,
            if self
                .capacity
                .iter()
                .all(|reading| reading.sample.state == AfterSampleState::Settled)
            {
                AfterSampleState::Settled
            } else {
                AfterSampleState::NotSettled
            },
            SnapshotEvidence::Unknown,
        )?;
        let causes: Vec<&str> = hint
            .causes
            .iter()
            .map(|cause| match cause {
                ShortfallCause::LocalSnapshots { .. } | ShortfallCause::LocalSnapshotsUnknown => {
                    "local snapshots can keep the blocks"
                }
                ShortfallCause::NotSettled => "the capacity reading did not settle",
                ShortfallCause::OtherWrites => "other apps can write in the same interval",
            })
            .collect();
        Some(format!(
            "Hint: the available capacity grew by less than a quarter of the removed bytes. Likely causes, none proven: {}.",
            causes.join("; ")
        ))
    }

    /// The sentence of the outcome line for an operation in `phase`.
    #[must_use]
    pub fn sentence(&self, phase: OperationPhase) -> String {
        let removed: String = self.removed_text();
        let capacity: String = self.capacity_text();
        match phase {
            OperationPhase::Unknown => format!(
                "The outcome is not known: {} of {} targets verified. {capacity}. Check the targets, then acknowledge the operation in History.",
                self.verified_targets, self.targets
            ),
            OperationPhase::Partial => format!(
                "{removed}; {} not done. {capacity}.",
                self.targets.saturating_sub(self.verified_targets)
            ),
            _ => format!("{removed}. {capacity}."),
        }
    }
}

/// The text of a known fact, or "not known" with its reason.
fn fact_text<T>(
    fact: &svalnir_core::action::WorktreeFact<T>,
    known: impl Fn(&T) -> String,
) -> String {
    match fact {
        svalnir_core::action::WorktreeFact::Known(value) => known(value),
        svalnir_core::action::WorktreeFact::Unknown(reason) => format!("not known ({reason})"),
    }
}

/// The confirmation of the worktree plan whose sealed binding is
/// `binding`: the branch, the verdict, each fact, and the work items.
#[must_use]
pub fn worktree_confirmation(
    binding: &svalnir_core::action::WorktreeBinding,
) -> WorktreeConfirmation {
    use svalnir_core::action::{WorktreeCount, WorktreeLanded, WorktreeVerdict};
    let count = |count: &WorktreeCount| {
        if count.more {
            format!("{} or more", count.count)
        } else {
            count.count.to_string()
        }
    };
    let yes_no = |value: &bool| if *value { "yes" } else { "no" }.to_owned();
    let facts = &binding.facts;
    let short: &str = binding
        .head_commit
        .get(..12)
        .unwrap_or(&binding.head_commit);
    WorktreeConfirmation {
        branch: binding
            .branch
            .clone()
            .unwrap_or_else(|| format!("detached HEAD at {short}")),
        verdict: match binding.verdict {
            WorktreeVerdict::NoWorkSeen => "no_work_seen",
            WorktreeVerdict::HasWork => "has_work",
            WorktreeVerdict::NotKnown => "not_known",
        }
        .to_owned(),
        facts: vec![
            format!(
                "Landed in the default branch: {}",
                fact_text(&facts.landed, |landed| match landed {
                    WorktreeLanded::Yes => "yes".to_owned(),
                    WorktreeLanded::No => "no".to_owned(),
                })
            ),
            format!(
                "Commits that no branch has: {}",
                fact_text(&facts.unique_commits, u64::to_string)
            ),
            format!(
                "Staged changes: {}",
                fact_text(&facts.staged_changes, yes_no)
            ),
            format!(
                "Changed tracked files: {}",
                fact_text(&facts.changed_files, u64::to_string)
            ),
            format!(
                "Files that Git does not track: {}",
                fact_text(&facts.untracked_files, count)
            ),
            format!(
                "Entries that Git ignores: {}",
                fact_text(&facts.ignored_entries, count)
            ),
            format!("Locked: {}", yes_no(&facts.locked)),
        ],
        changed: binding
            .work
            .changed
            .iter()
            .map(LosslessPath::display_label)
            .collect(),
        untracked: binding
            .work
            .untracked
            .iter()
            .map(LosslessPath::display_label)
            .collect(),
        ignored: binding.work.ignored.len(),
        // The second confirmation is for work that the sealed inspection
        // found; a plan made with the option for a worktree whose work is
        // gone has the verdict `no_work_seen` and needs none.
        with_work: binding.with_work && binding.verdict == WorktreeVerdict::HasWork,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A move to the Trash is not reclaimed capacity: its outcome line says
    /// "Moved to the Trash" and never "Removed" (`STOR-13`).
    #[test]
    fn a_trash_outcome_is_a_move_to_the_trash() {
        let outcome = CleanupOutcome {
            targets: 2,
            verified_targets: 2,
            removed_bytes: Some(1024),
            scope: None,
            capacity: vec![super::super::fixture_cleanup::capacity(10, 10)],
            to_trash: true,
            work_exact: true,
        };
        let sentence: String = outcome.sentence(OperationPhase::Completed);
        assert!(
            sentence.starts_with(
                "Moved to the Trash, verified by the executor: 1.0 KiB in 2 of 2 targets"
            ),
            "{sentence}"
        );
        assert!(sentence.contains("the Trash keeps the bytes"), "{sentence}");
        assert!(!sentence.contains("Removed"), "{sentence}");
    }

    fn inspection(plan: Option<PlanKind>, needs_clear: bool) -> RuleInspection {
        RuleInspection {
            rule: "go.build-cache".to_owned(),
            revision: "1".to_owned(),
            family: RuleFamily::Owner,
            producer: "go".to_owned(),
            lifecycle: "proposed".to_owned(),
            layouts: Vec::new(),
            plan,
            permits_plan: false,
            needs_clear,
            project_options: false,
            roots: Vec::new(),
            units: Vec::new(),
            units_omitted: 0,
            owner: None,
            notes: Vec::new(),
            problem: None,
        }
    }

    #[test]
    fn a_clear_rule_needs_the_consent_before_a_plan() {
        let rule = inspection(Some(PlanKind::Owner), true);
        let mut options = CleanupOptions::default();
        assert!(plan_gate(&rule, &options).is_some_and(|reason| reason.contains("consent")));
        options.include_clear = true;
        assert_eq!(plan_gate(&rule, &options), None);
    }

    #[test]
    fn an_inspection_only_rule_has_no_plan() {
        let rule = inspection(None, false);
        assert!(plan_gate(&rule, &CleanupOptions::default()).is_some());
    }

    #[test]
    fn a_proposed_rule_still_offers_its_plan_so_the_refusal_names_the_code() {
        // The lifecycle check is the decision of the plan builder and of the
        // agent; the control only explains, so it stays on.
        let rule = inspection(Some(PlanKind::Evict), false);
        assert_eq!(plan_gate(&rule, &CleanupOptions::default()), None);
    }

    #[test]
    fn the_window_has_at_most_one_plan_dialog() {
        let mut book = CleanupBook::default();
        let (first, first_cancel) = book.open("a").expect("opens");
        assert!(book.open("b").is_none());
        assert_eq!(book.open_rule(), Some("a"));
        let (second, second_cancel) = book.renew("a").expect("renews");
        // A newer request cancels the discovery of the one before it.
        assert!(first_cancel.is_cancelled());
        assert!(!second_cancel.is_cancelled());
        assert!(!book.finish(first, CleanupDraft::Preparing));
        assert!(book.finish(second, CleanupDraft::Preparing));
        book.close();
        // Closing the dialog cancels the discovery that runs.
        assert!(second_cancel.is_cancelled());
        assert!(!book.finish(second, CleanupDraft::Preparing));
        assert_eq!(book.open_rule(), None);
    }

    #[test]
    fn the_options_are_kept_for_each_rule() {
        let mut book = CleanupBook::default();
        let options = CleanupOptions {
            include_active: true,
            allow_unmarked: true,
            min_size: Some(1),
            include_clear: false,
        };
        book.set_options("a", options);
        assert_eq!(book.options("a"), options);
        assert_eq!(book.options("b"), CleanupOptions::default());
    }

    #[test]
    fn a_size_is_never_shown_larger_than_it_is() {
        assert_eq!(bytes_label(512), "512 bytes");
        assert_eq!(bytes_label(1536), "1.5 KiB");
        assert_eq!(bytes_label(1024 * 1024 - 1), "1023.9 KiB");
        assert_eq!(bytes_label(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn the_outcome_line_has_two_labeled_figures_for_each_final_state() {
        use super::super::fixture_cleanup::{operation_of, operation_phase, outcome};
        let complete = outcome(&operation_of("project.dependency-directory")).unwrap();
        let (phase, _) = operation_phase(&operation_of("project.dependency-directory"));
        assert_eq!(phase, OperationPhase::Completed);
        assert_eq!(
            complete.sentence(phase),
            "Removed, 2 of 2 targets verified. Allocated size estimate: 2.2 GiB. Observed capacity change: +2.0 GiB (40.0 GiB before, 42.0 GiB after) on startup-data (settled, 2 samples)."
        );
        // The two figures differ: the observed change is not the removal.
        assert_ne!(complete.removed_text(), complete.capacity_text());

        let partial = outcome(&operation_of("go.build-cache")).unwrap();
        let (phase, _) = operation_phase(&operation_of("go.build-cache"));
        assert_eq!(phase, OperationPhase::Partial);
        let sentence: String = partial.sentence(phase);
        assert!(
            sentence.starts_with("Scope of the command, private allocated: not measured"),
            "{sentence}"
        );
        assert!(sentence.contains("1 not done"), "{sentence}");

        let unknown = outcome(&operation_of("cargo.registry-cache")).unwrap();
        let (phase, _) = operation_phase(&operation_of("cargo.registry-cache"));
        assert_eq!(phase, OperationPhase::Unknown);
        let sentence: String = unknown.sentence(phase);
        assert!(
            sentence.starts_with("The outcome is not known: 1 of 3 targets verified."),
            "{sentence}"
        );
        assert!(
            sentence.contains("not measured (the volume did not answer)"),
            "{sentence}"
        );
    }

    #[test]
    fn a_capacity_decrease_and_no_observation_have_their_own_text() {
        assert_eq!(change_label(2048, 1024), "\u{2212}1.0 KiB");
        let outcome = CleanupOutcome {
            targets: 1,
            verified_targets: 1,
            removed_bytes: Some(1024),
            scope: None,
            capacity: Vec::new(),
            to_trash: false,
            work_exact: true,
        };
        assert_eq!(
            outcome.capacity_text(),
            "Observed capacity change: the journal has no observation"
        );
    }

    #[test]
    fn a_tile_has_the_eligible_reclaim_figures_of_its_rule() {
        let snapshot: CleanupSnapshot = super::super::fixture_cleanup::snapshot();
        let tiles = chart_rules(&snapshot);
        assert_ne!(tiles.len(), 0);
        let mut incomplete = tiles[0].0.clone();
        incomplete.problem = Some("inspection incomplete".to_owned());
        assert_eq!(incomplete.reclaim_figure(), None);
        for (rule, figure) in &tiles {
            let expected: u64 = rule
                .units
                .iter()
                .filter(|unit| {
                    unit.reason.is_none()
                        && !unit.partial
                        && matches!(
                            unit.size_kind,
                            SizeKind::PrivateAllocated | SizeKind::AllocatedUpperBound
                        )
                })
                .filter_map(|unit| unit.size)
                .sum();
            assert_eq!(*figure, expected, "{}", rule.rule);
        }
        // A rule with no figure has no tile and stays in the list.
        for rule in &snapshot.rules {
            let has_tile: bool = tiles.iter().any(|(tile, _)| tile.rule == rule.rule);
            assert_eq!(has_tile, rule.reclaim_figure().is_some(), "{}", rule.rule);
        }
        assert!(
            snapshot
                .rules
                .iter()
                .any(|rule| rule.reclaim_figure().is_none())
        );
    }

    #[test]
    fn a_proposed_rule_has_a_dim_tile_with_its_lifecycle_reason() {
        let mut rule = inspection(Some(PlanKind::Evict), false);
        assert_eq!(
            rule.dim_reason().as_deref(),
            Some("Lifecycle state proposed: this build makes no plan of this rule.")
        );
        rule.permits_plan = true;
        assert_eq!(rule.dim_reason(), None);
    }

    fn binding(with_work: bool) -> svalnir_core::action::WorktreeBinding {
        use svalnir_core::action::{
            WorktreeBinding, WorktreeCount, WorktreeFact, WorktreeFacts, WorktreeVerdict,
            WorktreeWork,
        };
        use svalnir_core::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
        let path = |text: &str| LosslessPath::from_bytes(text).unwrap();
        WorktreeBinding {
            record: path("/repo/.git/worktrees/feature"),
            record_object: FileObjectEvidence {
                device: DeviceNumber::new(1),
                inode: InodeNumber::new(2),
            },
            directory: None,
            head_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            branch: None,
            facts: WorktreeFacts {
                locked: false,
                modules: false,
                staged_changes: WorktreeFact::Known(false),
                changed_files: WorktreeFact::Known(u64::from(with_work)),
                untracked_files: WorktreeFact::Known(WorktreeCount {
                    count: 0,
                    more: false,
                }),
                ignored_entries: WorktreeFact::Known(WorktreeCount {
                    count: 2,
                    more: true,
                }),
                unique_commits: WorktreeFact::Known(0),
                landed: WorktreeFact::Unknown("default_branch_not_known".to_owned()),
            },
            verdict: if with_work {
                WorktreeVerdict::HasWork
            } else {
                WorktreeVerdict::NoWorkSeen
            },
            work: WorktreeWork {
                changed: if with_work {
                    vec![path("src/lib.rs")]
                } else {
                    Vec::new()
                },
                untracked: Vec::new(),
                ignored: vec![path("target"), path(".env")],
            },
            with_work,
        }
    }

    #[test]
    fn the_worktree_confirmation_names_the_branch_the_facts_and_the_work() {
        let shown = worktree_confirmation(&binding(true));
        assert_eq!(shown.branch, "detached HEAD at 0123456789ab");
        assert_eq!(shown.verdict, "has_work");
        assert!(shown.with_work);
        assert_eq!(shown.changed, ["src/lib.rs"]);
        assert_eq!(shown.ignored, 2);
        assert!(
            shown.facts.contains(
                &"Landed in the default branch: not known (default_branch_not_known)".to_owned()
            ),
            "{:?}",
            shown.facts
        );
        assert!(
            shown
                .facts
                .contains(&"Entries that Git ignores: 2 or more".to_owned())
        );
        let quiet = worktree_confirmation(&binding(false));
        assert_eq!(quiet.verdict, "no_work_seen");
        assert!(!quiet.with_work);
        assert_eq!(quiet.changed, Vec::<String>::new());
    }

    #[test]
    fn a_worktree_plan_names_the_directory_or_the_record_when_it_is_gone() {
        use std::path::{Path, PathBuf};
        let record: &Path = Path::new("/repo/.git/worktrees/feature");
        let directory: &Path = Path::new("/work/feature");
        assert_eq!(
            worktree_plan_path(true, Some(directory), record),
            Some(PathBuf::from(directory))
        );
        assert_eq!(
            worktree_plan_path(false, Some(directory), record),
            Some(PathBuf::from(record))
        );
        assert_eq!(worktree_plan_path(true, None, record), None);
    }

    #[test]
    fn a_plan_with_the_option_and_no_work_now_needs_no_second_confirmation() {
        let mut sealed = binding(false);
        sealed.with_work = true;
        assert!(!worktree_confirmation(&sealed).with_work);
    }

    #[test]
    fn the_second_confirmation_is_cleared_by_each_plan_and_each_close() {
        let mut book = CleanupBook::default();
        assert!(book.open("git.linked-worktree").is_some());
        book.work_confirmed = true;
        assert!(book.renew("git.linked-worktree").is_some());
        assert!(!book.work_confirmed);
        book.work_confirmed = true;
        book.close();
        assert!(!book.work_confirmed);
    }
}

#[cfg(test)]
mod shortfall_tests {
    use super::{CleanupOutcome, Measured};

    const GIB: u64 = 1024 * 1024 * 1024;

    fn outcome(after: u64, settled: bool) -> CleanupOutcome {
        let mut reading = super::super::fixture_cleanup::capacity(10 * GIB, after);
        if !settled {
            reading.sample.state = svalnir_core::action::AfterSampleState::NotSettled;
        }
        CleanupOutcome {
            targets: 2,
            verified_targets: 2,
            removed_bytes: Some(4 * GIB),
            scope: None,
            capacity: vec![reading],
            to_trash: false,
            work_exact: true,
        }
    }

    #[test]
    fn every_volume_contributes_to_the_change_and_only_final_readings_get_a_hint() {
        use svalnir_core::action::AfterSampleState;
        let mut report = outcome(10 * GIB + GIB / 2, true);
        let mut second = report.capacity[0].clone();
        second.volume = "external".to_owned();
        report.capacity.push(second);
        assert!(
            report
                .capacity_text()
                .contains("startup-data (settled, 2 samples)")
        );
        assert!(
            report
                .capacity_text()
                .contains("external (settled, 2 samples)")
        );
        assert!(report.shortfall_hint().is_none());
        report.capacity[1].delta = None;
        assert!(report.capacity_text().contains("not comparable"));
        assert!(report.shortfall_hint().is_none());
        report.capacity.pop();
        report.capacity[0].sample.state = AfterSampleState::Pending;
        assert!(report.awaiting_capacity());
        assert!(report.shortfall_hint().is_none());
        report.capacity[0].sample.state = AfterSampleState::Settled;
        assert!(report.shortfall_hint().is_some());
        report.work_exact = false;
        assert!(report.removed_text().contains("at least 4.0 GiB"));
    }

    #[test]
    fn the_hint_is_given_only_below_a_quarter_of_the_removed_bytes() {
        // Removed 4 GiB; the capacity grew 0.5 GiB: a hint.
        let small = outcome(10 * GIB + GIB / 2, true).shortfall_hint().unwrap();
        assert!(small.starts_with("Hint:"), "{small}");
        assert!(small.contains("local snapshots"));
        assert!(small.contains("other apps"));
        assert!(!small.contains("did not settle"));
        // A sample that did not settle is a cause too.
        assert!(
            outcome(10 * GIB, false)
                .shortfall_hint()
                .unwrap()
                .contains("did not settle")
        );
        // At a quarter and above: no hint.
        assert_eq!(outcome(11 * GIB, true).shortfall_hint(), None);
        assert_eq!(outcome(14 * GIB, true).shortfall_hint(), None);
        // A move to the Trash and an unknown change: no hint.
        let mut trash = outcome(10 * GIB, true);
        trash.to_trash = true;
        assert_eq!(trash.shortfall_hint(), None);
        let mut unknown = outcome(10 * GIB, true);
        unknown.capacity[0].before = Measured::Unavailable("no reading".to_owned());
        unknown.capacity[0].delta = None;
        assert_eq!(unknown.shortfall_hint(), None);
    }
}

#[cfg(test)]
mod removal_tests {
    use super::{CleanupBook, Removal};

    #[test]
    fn a_tile_loses_its_share_of_verified_targets_from_its_end() {
        let removal = |verified: usize, targets: usize| Removal { verified, targets };
        assert!((removal(0, 3).fill() - 1.0).abs() < f32::EPSILON);
        assert!((removal(1, 3).fill() - 2.0 / 3.0).abs() < 1e-6);
        assert!((removal(3, 3).fill()).abs() < f32::EPSILON);
        // A count above the targets and a plan with no target stay in range.
        assert!((removal(5, 3).fill()).abs() < f32::EPSILON);
        assert!((removal(0, 0).fill() - 1.0).abs() < f32::EPSILON);
        assert_eq!(removal(2, 3).text(), "2 of 3 targets removed");
    }

    #[test]
    fn a_removal_stays_until_a_later_inspection_and_each_rule_has_its_own() {
        let mut book = CleanupBook::default();
        book.set_removal(
            "a.rule",
            Removal {
                verified: 1,
                targets: 3,
            },
        );
        book.set_removal(
            "a.rule",
            Removal {
                verified: 2,
                targets: 3,
            },
        );
        assert_eq!(
            book.removal("a.rule"),
            Some(Removal {
                verified: 2,
                targets: 3
            })
        );
        assert_eq!(book.removal("b.rule"), None);
        book.clear_removals();
        assert_eq!(book.removal("a.rule"), None);
        // The first inspection keeps the marks, and each later one clears
        // them.
        book.set_removal(
            "a.rule",
            Removal {
                verified: 1,
                targets: 3,
            },
        );
        book.inspection_shown();
        assert!(book.removal("a.rule").is_some());
        book.inspection_shown();
        assert_eq!(book.removal("a.rule"), None);
    }
}
