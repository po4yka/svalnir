//! The cleanup rules of a fixture: synthetic inspections and plans. Nothing
//! is read and nothing is recorded.
//!
//! Three rules have a fixture lifecycle state that permits a manual plan, so
//! that a screenshot shows a sealed plan; the state names no validation
//! record. Each other rule is `proposed`, as in a released build, and its
//! plan is refused with `rule_mode_not_validated`. The fixture follows the
//! discovery of the agent: a unit that holds a Git repository is not a
//! candidate (`nested_repository`), so an eviction plan leaves it out.

use super::{
    ActionState, Unavailable,
    cleanup::{
        CleanupOutcome, CleanupProposal, CleanupRequest, CleanupSnapshot, CleanupTarget,
        DUPLICATES_PLAN, OwnerFacts, PlanKind, RootRow, RuleFamily, RuleInspection, SizeKind,
        TRASH_PLAN, TRASH_STATEMENT, TrashSelection, UnitFacts, UnitRow, WorktreeConfirmation,
        WorktreeMark, WorktreeSelection, repository_warning,
    },
};
use crate::data::model::{Measured, OperationPhase};
use std::time::{Duration, SystemTime};
use svalnir_agent::rules::{
    XCODE_DERIVED_DATA_REVISION, clear::CLEAR_RULE_REVISION, producers::EXTENDED_RULE_REVISION,
    projects::PROJECT_RULE_REVISION, worktrees::WORKTREE_RULE_REVISION,
};

/// The plan digest of a fixture plan: the form of a SHA-256 content digest,
/// of no real plan.
const FIXTURE_DIGEST: &str =
    "sha256:5f1c0e9a3b7d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e";

/// The lifetime of a fixture plan.
const PLAN_LIFETIME: Duration = Duration::from_secs(300);

/// The lifecycle text of a fixture rule that permits a manual plan.
pub const FIXTURE_LIFECYCLE: &str = "manual_action_validated (fixture, no validation record)";

const MIB: u64 = 1024 * 1024;

fn unit(path: &str, size: u64, kind: SizeKind, reason: Option<&str>) -> UnitRow {
    UnitRow {
        path: path.to_owned(),
        size: Some(size),
        size_kind: kind,
        partial: false,
        reason: reason.map(str::to_owned),
        exclude_path: Some(path.to_owned()),
        worktree: None,
        facts: UnitFacts::default(),
    }
}

fn root(path: &str, state: &str) -> RootRow {
    RootRow {
        path: path.to_owned(),
        state: state.to_owned(),
    }
}

/// The revision of the rule `rule` in the registry of this build. The
/// producer rules that extend a cache rule or an owner tool have the
/// revision of [`EXTENDED_RULE_REVISION`].
fn revision_of(rule: &str) -> &'static str {
    match rule {
        "project.dependency-directory" => PROJECT_RULE_REVISION,
        "git.linked-worktree" => WORKTREE_RULE_REVISION,
        "cargo.registry-cache" => CLEAR_RULE_REVISION,
        "xcode.inactive-derived-data" => XCODE_DERIVED_DATA_REVISION,
        _ => EXTENDED_RULE_REVISION,
    }
}

/// A rule with no root, no unit, and one layout in its lifecycle state.
fn base(
    rule: &str,
    family: RuleFamily,
    producer: &str,
    validated: bool,
    plan: Option<PlanKind>,
) -> RuleInspection {
    let lifecycle: &str = if validated {
        FIXTURE_LIFECYCLE
    } else {
        "proposed"
    };
    RuleInspection {
        rule: rule.to_owned(),
        revision: revision_of(rule).to_owned(),
        family,
        producer: producer.to_owned(),
        lifecycle: lifecycle.to_owned(),
        layouts: Vec::new(),
        plan,
        permits_plan: validated,
        needs_clear: false,
        project_options: false,
        roots: Vec::new(),
        units: Vec::new(),
        units_omitted: 0,
        owner: None,
        notes: Vec::new(),
        problem: None,
    }
}

fn project_rule() -> RuleInspection {
    RuleInspection {
        project_options: true,
        roots: vec![root("/Users/fixture/Projects", "examined")],
        units: vec![
            unit(
                "/Users/fixture/Projects/web-shop/node_modules",
                1_240 * MIB,
                SizeKind::PrivateAllocated,
                None,
            ),
            unit(
                "/Users/fixture/Projects/engine/target",
                3_610 * MIB,
                SizeKind::PrivateAllocated,
                Some("nested_repository"),
            ),
            unit(
                "/Users/fixture/Projects/notes-app/node_modules",
                86 * MIB,
                SizeKind::PrivateAllocated,
                None,
            ),
            unit(
                "/Users/fixture/Projects/api/node_modules",
                640 * MIB,
                SizeKind::PrivateAllocated,
                Some("project_active"),
            ),
            unit(
                "/Users/fixture/Projects/cli-tool/target",
                410 * MIB,
                SizeKind::AllocatedUpperBound,
                Some("project_busy"),
            ),
        ],
        ..base(
            "project.dependency-directory",
            RuleFamily::Project,
            "npm, pnpm, yarn, cargo",
            true,
            Some(PlanKind::Evict),
        )
    }
}

fn go_rule() -> RuleInspection {
    RuleInspection {
        needs_clear: true,
        roots: vec![root("/Users/fixture/Library/Caches/go-build", "examined")],
        units: vec![unit(
            "/Users/fixture/Library/Caches/go-build",
            2_300 * MIB,
            SizeKind::PrivateAllocated,
            None,
        )],
        owner: Some(OwnerFacts {
            kind: "clear".to_owned(),
            command: "/opt/homebrew/bin/go clean -cache".to_owned(),
            environment: vec![
                "GOCACHE=/Users/fixture/Library/Caches/go-build".to_owned(),
                "GOFLAGS=".to_owned(),
            ],
            effect: "go removes each file of its build cache.".to_owned(),
            consequence: "The next build of each Go project compiles its packages again, also of a project that you use now.".to_owned(),
            scope: "/Users/fixture/Library/Caches/go-build".to_owned(),
        }),
        ..base("go.build-cache", RuleFamily::Owner, "go", true, Some(PlanKind::Owner))
    }
}

fn homebrew_rule() -> RuleInspection {
    RuleInspection {
        roots: vec![root("/Users/fixture/Library/Caches/Homebrew", "examined")],
        units: vec![unit(
            "/Users/fixture/Library/Caches/Homebrew",
            1_870 * MIB,
            SizeKind::WholeCache,
            None,
        )],
        owner: Some(OwnerFacts {
            kind: "prune".to_owned(),
            command: "/opt/homebrew/bin/brew cleanup --prune=all".to_owned(),
            environment: vec!["HOMEBREW_NO_AUTO_UPDATE=1".to_owned()],
            effect: "Homebrew removes the downloads and the old versions that no installed formula uses.".to_owned(),
            consequence: "A later install downloads a removed file again.".to_owned(),
            scope: "/Users/fixture/Library/Caches/Homebrew".to_owned(),
        }),
        ..base(
            "homebrew.cleanup",
            RuleFamily::Owner,
            "homebrew",
            false,
            Some(PlanKind::Owner),
        )
    }
}

fn cargo_clear_rule() -> RuleInspection {
    RuleInspection {
        needs_clear: true,
        roots: vec![
            root("/Users/fixture/.cargo/registry/cache", "from default .cargo/registry/cache"),
            root("/Users/fixture/.cargo/registry/src", "from default .cargo/registry/src"),
        ],
        units: vec![
            unit(
                "/Users/fixture/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f",
                612 * MIB,
                SizeKind::AllocatedUpperBound,
                None,
            ),
            unit(
                "/Users/fixture/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f",
                2_050 * MIB,
                SizeKind::AllocatedUpperBound,
                Some("active_producer"),
            ),
        ],
        notes: vec![
            "Kept: `~/.cargo/registry/index`, `~/.cargo/git`, `~/.cargo/bin`, and the configuration and credentials of the Cargo home stay.".to_owned(),
            "After a removal: the next build downloads each removed crate archive again; `cargo build --offline` fails for a crate whose archive is gone.".to_owned(),
        ],
        ..base(
            "cargo.registry-cache",
            RuleFamily::Clear,
            "cargo",
            true,
            Some(PlanKind::Evict),
        )
    }
}

fn pnpm_rule() -> RuleInspection {
    RuleInspection {
        roots: vec![root("/Users/fixture/Library/pnpm/store", "examined")],
        units: vec![unit(
            "/Users/fixture/Library/pnpm/store/v10",
            4_020 * MIB,
            SizeKind::AllocatedNotReclaim,
            None,
        )],
        ..base("pnpm.content-store", RuleFamily::Cache, "pnpm", false, None)
    }
}

/// The fixture worktree with work: a changed file and a file that Git does
/// not track.
pub const WORKTREE_WITH_WORK: &str = "/Users/fixture/Projects/engine/.worktrees/fix-cache";

/// The fixture worktree with no work seen, whose commit is in the default
/// branch.
pub const WORKTREE_LANDED: &str = "/Users/fixture/Projects/engine/.worktrees/landed-docs";

/// The record of the fixture worktree whose directory is gone: its plan
/// names the record and has it as its one target.
pub const WORKTREE_GONE_RECORD: &str = "/Users/fixture/Projects/engine/.git/worktrees/gone-spike";

fn worktree_mark(
    available: bool,
    needs_with_work: bool,
    refusal: Option<&str>,
    plan_path: &str,
) -> WorktreeMark {
    WorktreeMark {
        available,
        needs_with_work,
        refusal: refusal.map(str::to_owned),
        plan_path: std::path::PathBuf::from(plan_path),
    }
}

fn worktree_unit(path: &str, mark: WorktreeMark) -> UnitRow {
    UnitRow {
        path: path.to_owned(),
        size: None,
        size_kind: SizeKind::AllocatedUpperBound,
        partial: false,
        reason: mark.refusal.clone(),
        exclude_path: Some(path.to_owned()),
        worktree: Some(mark),
        facts: UnitFacts::default(),
    }
}

fn worktree_rule() -> RuleInspection {
    RuleInspection {
        roots: vec![root("/Users/fixture/Projects", "examined")],
        units: vec![
            worktree_unit(
                WORKTREE_LANDED,
                worktree_mark(true, false, None, WORKTREE_LANDED),
            ),
            worktree_unit(
                WORKTREE_WITH_WORK,
                worktree_mark(true, true, None, WORKTREE_WITH_WORK),
            ),
            worktree_unit(
                "/Users/fixture/Projects/engine/.worktrees/locked-spike",
                worktree_mark(
                    false,
                    false,
                    Some("worktree_locked"),
                    "/Users/fixture/Projects/engine/.worktrees/locked-spike",
                ),
            ),
            // The directory is gone: the plan names the record.
            worktree_unit(
                "/Users/fixture/Projects/engine/.worktrees/gone-spike",
                worktree_mark(true, false, None, WORKTREE_GONE_RECORD),
            ),
        ],
        ..base(
            "git.linked-worktree",
            RuleFamily::Worktree,
            "git",
            true,
            Some(PlanKind::Worktree),
        )
    }
}

/// The worktree plan of a fixture selection.
fn worktree_proposal(
    request: &CleanupRequest,
    available: bool,
) -> Result<CleanupProposal, ActionState> {
    let selection: &WorktreeSelection = request
        .worktree
        .as_ref()
        .ok_or_else(|| ActionState::refused("worktree_required"))?;
    if !available {
        return Err(ActionState::Unavailable(Unavailable::NoAgent));
    }
    let path: String = selection.path.display().to_string();
    let with_work: bool = path == WORKTREE_WITH_WORK;
    // A record names a worktree whose directory is gone: the record is the
    // one target.
    let record_only: bool = path == WORKTREE_GONE_RECORD;
    if with_work && !selection.with_work {
        return Err(ActionState::refused("worktree_has_work"));
    }
    let name: &str = path.rsplit('/').next().unwrap_or_default();
    let record: String = format!("/Users/fixture/Projects/engine/.git/worktrees/{name}");
    let mut targets: Vec<CleanupTarget> = vec![CleanupTarget {
        path: record,
        estimate: None,
    }];
    if !record_only {
        targets.insert(
            0,
            CleanupTarget {
                path: path.clone(),
                estimate: None,
            },
        );
    }
    let (changed, untracked): (Vec<String>, Vec<String>) = if with_work {
        (
            vec!["src/cache.rs".to_owned()],
            vec!["notes/plan.md".to_owned()],
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let facts: Vec<String> = vec![
        format!(
            "Landed in the default branch: {}",
            if with_work { "no" } else { "yes" }
        ),
        "Commits that no branch has: 0".to_owned(),
        "Staged changes: no".to_owned(),
        format!("Changed tracked files: {}", changed.len()),
        format!("Files that Git does not track: {}", untracked.len()),
        "Entries that Git ignores: 1".to_owned(),
        "Locked: no".to_owned(),
    ];
    Ok(CleanupProposal {
        rule: request.rule.clone(),
        kind: PlanKind::Worktree,
        plan_id: Some("plan-fixture-worktree".to_owned()),
        digest: Some(FIXTURE_DIGEST.to_owned()),
        target_count: targets.len(),
        estimate: None,
        estimate_statement: TRASH_STATEMENT.to_owned(),
        omitted_count: 0,
        omitted: Vec::new(),
        warnings: Vec::new(),
        owner: None,
        consequence: "The directory of the worktree and then its record move to the Trash. Git then no longer lists the worktree.".to_owned(),
        permanent: false,
        clear: false,
        expires_at: SystemTime::now() + PLAN_LIFETIME,
        plan: None,
        worktree: Some(WorktreeConfirmation {
            branch: name.to_owned(),
            verdict: if with_work { "has_work" } else { "no_work_seen" }.to_owned(),
            facts,
            changed,
            untracked,
            ignored: 1,
            with_work,
        }),
        targets,
    })
}

fn xcode_rule() -> RuleInspection {
    RuleInspection {
        layouts: vec![
            ("derived-data-project-v1".to_owned(), "proposed".to_owned()),
            ("derived-data-orphan-v1".to_owned(), "proposed".to_owned()),
        ],
        roots: vec![root(
            "/Users/fixture/Library/Developer/Xcode/DerivedData",
            "examined",
        )],
        notes: vec!["The layout derived-data-orphan-v1 is the project directory whose project is gone; it is for a manual eviction only.".to_owned()],
        ..base(
            "xcode.inactive-derived-data",
            RuleFamily::Xcode,
            "xcode",
            false,
            Some(PlanKind::Evict),
        )
    }
}

/// The inspections of the fixture rules.
#[must_use]
pub fn inspections() -> Vec<RuleInspection> {
    vec![
        project_rule(),
        go_rule(),
        homebrew_rule(),
        cargo_clear_rule(),
        pnpm_rule(),
        worktree_rule(),
        xcode_rule(),
    ]
}

/// The project facts of a fixture unit of `project.dependency-directory`:
/// the layout and the project from its path, a class from its reason, and an
/// activity some days before now.
fn project_unit_facts(unit: &mut UnitRow, days: u64) {
    use svalnir_core::rule::regret::RegretClass;
    let path = std::path::Path::new(&unit.path);
    let layout: &str = match path.file_name().and_then(|name| name.to_str()) {
        Some("node_modules") => "node-modules",
        Some("target") => "cargo-target",
        _ => "user-configured",
    };
    unit.facts = UnitFacts {
        layout: Some(layout.to_owned()),
        project: path.parent().map(|parent| parent.display().to_string()),
        class: Some(if unit.reason.is_some() {
            RegretClass::Rebuild
        } else {
            RegretClass::Quiet
        }),
        last_activity: SystemTime::now().checked_sub(Duration::from_secs(days * 86_400)),
    };
}

fn fixture_projects() -> svalnir_agent::rules::projects_view::ProjectsView {
    use std::path::PathBuf;

    use svalnir_agent::rules::projects::RecencyState;
    use svalnir_agent::rules::projects_view::{CheckoutRow, ProjectRow, ProjectsView};
    use svalnir_agent::rules::worktrees::{Landed, WorktreeVerdict};
    let project = |path: &str, activity: RecencyState, units: u64, bytes: u64| ProjectRow {
        project: PathBuf::from(path),
        repository: Some(PathBuf::from(path)),
        checkouts: Vec::new(),
        activity: Some(activity),
        units,
        unit_bytes: bytes,
        units_not_measured: 0,
    };
    let mut shop = project(
        "/Users/fixture/Projects/web-shop",
        RecencyState::Quiet,
        3,
        2_400_000_000,
    );
    shop.checkouts = vec![
        CheckoutRow {
            path: Some(PathBuf::from("/Users/fixture/Projects/web-shop-fix-cart")),
            branch: Some("fix-cart".to_owned()),
            verdict: WorktreeVerdict::NoWorkSeen,
            landed: Some(Landed::Yes),
        },
        CheckoutRow {
            path: Some(PathBuf::from("/Users/fixture/Projects/web-shop-search")),
            branch: Some("search".to_owned()),
            verdict: WorktreeVerdict::HasWork,
            landed: Some(Landed::No),
        },
    ];
    let mut api = project(
        "/Users/fixture/Projects/api",
        RecencyState::Busy,
        2,
        860_000_000,
    );
    api.units_not_measured = 1;
    ProjectsView {
        projects: vec![
            shop,
            api,
            project(
                "/Users/fixture/Projects/notes-app",
                RecencyState::Active,
                1,
                120_000_000,
            ),
        ],
        truncated: false,
    }
}

/// The snapshot of the fixture rules.
#[must_use]
pub fn snapshot() -> CleanupSnapshot {
    let mut snapshot = CleanupSnapshot {
        rules: inspections(),
        captured_at: SystemTime::now(),
        projects: Some(fixture_projects()),
    };
    for rule in &mut snapshot.rules {
        if rule.rule == "project.dependency-directory" {
            for (index, unit) in rule.units.iter_mut().enumerate() {
                project_unit_facts(unit, 3 + 9 * u64::try_from(index).unwrap_or(0));
            }
        }
    }
    if let Ok(registry) = svalnir_agent::rules::ReviewedRules::new() {
        super::cleanup::assign_classes(&mut snapshot, &registry);
    }
    snapshot
}

/// The Trash plan of a fixture selection: one target for each selected
/// entry, and a repository warning for an entry whose name has `repo`.
fn trash_proposal(
    request: &CleanupRequest,
    available: bool,
) -> Result<CleanupProposal, ActionState> {
    let selection: &TrashSelection = request
        .selection
        .as_ref()
        .filter(|selection| !selection.entries.is_empty())
        .ok_or_else(|| ActionState::refused("entry_not_in_scan"))?;
    if !available {
        return Err(ActionState::Unavailable(Unavailable::NoAgent));
    }
    let targets: Vec<CleanupTarget> = selection
        .entries
        .iter()
        .map(|path| CleanupTarget {
            path: path.display().to_string(),
            estimate: None,
        })
        .collect();
    let warnings: Vec<String> = selection
        .entries
        .iter()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().contains("repo"))
        })
        .map(|path| {
            repository_warning(
                &path.display().to_string(),
                "nested_repository",
                Some(".git"),
            )
        })
        .collect();
    Ok(CleanupProposal {
        rule: request.rule.clone(),
        kind: PlanKind::Trash,
        plan_id: Some("plan-fixture-trash".to_owned()),
        digest: Some(FIXTURE_DIGEST.to_owned()),
        target_count: targets.len(),
        estimate: None,
        estimate_statement: TRASH_STATEMENT.to_owned(),
        omitted_count: 0,
        omitted: Vec::new(),
        warnings,
        owner: None,
        consequence: "Each entry is moved to the Trash of its volume. The Trash keeps the bytes until it is emptied, so the available capacity does not grow.".to_owned(),
        permanent: false,
        clear: false,
        expires_at: SystemTime::now() + PLAN_LIFETIME,
        plan: None,
        worktree: None,
        targets,
    })
}

/// A fixture plan of `rule` with targets, for a test of the queue.
#[cfg(test)]
#[must_use]
pub fn proposal_for_tests(rule: &str) -> CleanupProposal {
    let request = CleanupRequest {
        rule: rule.to_owned(),
        kind: PlanKind::Evict,
        options: super::cleanup::CleanupOptions::default(),
        cancel: svalnir_agent::scan::CancellationToken::new(),
        selection: None,
        worktree: None,
    };
    let mut made = proposal(&request, true)
        .or_else(|_| {
            proposal(
                &CleanupRequest {
                    rule: "project.dependency-directory".to_owned(),
                    ..request
                },
                true,
            )
        })
        .unwrap_or_else(|_| unreachable!("the fixture has a plan of the project rule"));
    made.rule = rule.to_owned();
    made
}

/// The plan of `request` for a fixture. `available` is false when the
/// fixture has no agent.
///
/// # Errors
///
/// Returns the refusal of the rule, or the state of an unavailable agent.
pub fn proposal(request: &CleanupRequest, available: bool) -> Result<CleanupProposal, ActionState> {
    if request.kind == PlanKind::Trash {
        return trash_proposal(request, available);
    }
    if request.kind == PlanKind::Worktree {
        return worktree_proposal(request, available);
    }
    let rules: Vec<RuleInspection> = inspections();
    let rule: &RuleInspection = rules
        .iter()
        .find(|rule| rule.rule == request.rule)
        .ok_or_else(|| ActionState::refused("unknown_rule"))?;
    // The checks have the order of the CLI: the lifecycle state, then the
    // consent, before anything is read.
    if !rule.permits_plan || rule.plan != Some(request.kind) {
        return Err(ActionState::refused("rule_mode_not_validated"));
    }
    if rule.needs_clear && !request.options.include_clear {
        return Err(ActionState::refused("clear_not_included"));
    }
    if !available {
        return Err(ActionState::Unavailable(Unavailable::NoAgent));
    }
    let mut targets: Vec<CleanupTarget> = Vec::new();
    let mut omitted: Vec<(String, String)> = Vec::new();
    for unit in &rule.units {
        let active: bool = unit.reason.as_deref() == Some("project_active");
        let below: bool = request
            .options
            .min_size
            .is_some_and(|minimum| unit.size.unwrap_or(0) < minimum);
        match &unit.reason {
            Some(reason) if !(active && request.options.include_active) => {
                omitted.push((unit.path.clone(), reason.clone()));
            }
            _ if below => omitted.push((unit.path.clone(), "below_minimum_size".to_owned())),
            _ => targets.push(CleanupTarget {
                path: unit.path.clone(),
                estimate: unit.size,
            }),
        }
    }
    let estimate: Option<u64> = targets.iter().map(|target| target.estimate).sum();
    let consequence: &str = match request.kind {
        PlanKind::Evict => {
            "Each entry is removed from the disk, not moved to the Trash. There is no undo. The producer makes the data again when a project needs it."
        }
        PlanKind::Owner => {
            "The producer runs its own command on the scope. There is no undo. Svalnir measures the scope again after the command."
        }
        // A rule has no Trash plan; `trash_proposal` and
        // `worktree_proposal` make them.
        PlanKind::Trash | PlanKind::Worktree => {
            return Err(ActionState::refused("rule_mode_not_validated"));
        }
    };
    let count: usize = targets.len();
    Ok(CleanupProposal {
        rule: rule.rule.clone(),
        kind: request.kind,
        plan_id: (count > 0).then(|| "plan-fixture-cleanup".to_owned()),
        digest: (count > 0).then(|| FIXTURE_DIGEST.to_owned()),
        target_count: count,
        estimate,
        estimate_statement: "The estimate is the private allocated size at the discovery. It is not a measured result: the agent measures the volume again after the plan.".to_owned(),
        omitted_count: omitted.len(),
        omitted,
        warnings: Vec::new(),
        owner: rule.owner.clone(),
        consequence: consequence.to_owned(),
        permanent: true,
        clear: rule.needs_clear,
        expires_at: SystemTime::now() + PLAN_LIFETIME,
        plan: None,
        worktree: None,
        targets,
    })
}

/// The operation of the fixture cleanup of `rule`.
#[must_use]
pub fn operation_of(rule: &str) -> String {
    format!("op-fixture-clean-{rule}")
}

/// The final phase of a fixture cleanup operation: Partial for the rule of
/// Go, an unknown outcome for the clear rule of Cargo, and Completed for
/// each other rule, so that each outcome line has a fixture.
#[must_use]
pub fn operation_phase(operation: &str) -> (OperationPhase, String) {
    match operation.strip_prefix("op-fixture-clean-") {
        Some("go.build-cache") => (OperationPhase::Partial, "Partial".to_owned()),
        Some("cargo.registry-cache") => (OperationPhase::Unknown, "UnknownOutcome".to_owned()),
        _ => (OperationPhase::Completed, "Completed".to_owned()),
    }
}

pub(super) fn capacity(before: u64, after: u64) -> crate::data::records::CapacityReading {
    crate::data::records::CapacityReading {
        volume: "startup-data".to_owned(),
        before: Measured::Value(before),
        after: Measured::Value(after),
        delta: Some(i128::from(after) - i128::from(before)),
        sample: svalnir_core::action::AfterSample {
            state: svalnir_core::action::AfterSampleState::Settled,
            samples: 2,
        },
    }
}

/// The fixture outcome of a cleanup operation.
#[must_use]
pub fn outcome(operation: &str) -> Option<CleanupOutcome> {
    const GIB: u64 = 1024 * 1024 * 1024;
    match operation.strip_prefix("op-fixture-clean-")? {
        // A move to the Trash: the capacity does not grow.
        rule if rule == TRASH_PLAN || rule == DUPLICATES_PLAN => Some(CleanupOutcome {
            targets: 2,
            verified_targets: 2,
            removed_bytes: Some(4 * GIB),
            scope: None,
            capacity: vec![capacity(40 * GIB, 40 * GIB)],
            to_trash: true,
            work_exact: true,
        }),
        "go.build-cache" => Some(CleanupOutcome {
            targets: 1,
            verified_targets: 0,
            removed_bytes: None,
            scope: Some((
                Measured::Value(3 * GIB),
                Measured::Unavailable("no measurement after the command".to_owned()),
            )),
            capacity: vec![capacity(40 * GIB, 41 * GIB)],
            to_trash: false,
            work_exact: true,
        }),
        "cargo.registry-cache" => Some(CleanupOutcome {
            targets: 3,
            verified_targets: 1,
            removed_bytes: Some(GIB / 2),
            scope: None,
            capacity: vec![crate::data::records::CapacityReading {
                after: Measured::Unavailable("the volume did not answer".to_owned()),
                delta: None,
                sample: svalnir_core::action::AfterSample {
                    state: svalnir_core::action::AfterSampleState::NotSettled,
                    samples: 5,
                },
                ..capacity(40 * GIB, 40 * GIB)
            }],
            to_trash: false,
            work_exact: true,
        }),
        _ => Some(CleanupOutcome {
            targets: 2,
            verified_targets: 2,
            removed_bytes: Some(2 * GIB + GIB / 4),
            scope: None,
            capacity: vec![capacity(40 * GIB, 42 * GIB)],
            to_trash: false,
            work_exact: true,
        }),
    }
}

/// The fixture exclusions: the personal folders of the template default,
/// with no remove control, and one path that the user added.
#[must_use]
pub fn exclusions() -> Vec<svalnir_agent::client::cleanup::exclusions::ExclusionRow> {
    use svalnir_agent::client::cleanup::exclusions::{ExclusionRow, ExclusionSize};
    use svalnir_core::config::ExclusionScope;
    const GIB: u64 = 1024 * 1024 * 1024;
    let row =
        |path: &str, scope: ExclusionScope, default: bool, size: ExclusionSize| ExclusionRow {
            path: path.to_owned(),
            expanded: Some(path.replacen('~', "/Users/fixture", 1)),
            scope,
            default_protection: default,
            size,
        };
    let measured = |bytes: u64| ExclusionSize::Measured {
        allocated_bytes: bytes,
        complete: true,
    };
    vec![
        row(
            "~/Desktop",
            ExclusionScope::ManualAndAutomatic,
            true,
            measured(GIB / 3),
        ),
        row(
            "~/Documents",
            ExclusionScope::ManualAndAutomatic,
            true,
            ExclusionSize::Measured {
                allocated_bytes: 41 * GIB,
                complete: false,
            },
        ),
        row(
            "~/Downloads",
            ExclusionScope::ManualAndAutomatic,
            true,
            measured(12 * GIB),
        ),
        row(
            "~/Public",
            ExclusionScope::ManualAndAutomatic,
            true,
            ExclusionSize::Unavailable {
                reason: "path_absent".to_owned(),
            },
        ),
        row(
            "~/Developer/keep",
            ExclusionScope::ManualAndAutomatic,
            false,
            measured(3 * GIB),
        ),
        row(
            "~/Library/Caches/keep",
            ExclusionScope::Automatic,
            false,
            measured(GIB / 2),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::cleanup::CleanupOptions;

    fn request(rule: &str, kind: PlanKind, options: CleanupOptions) -> CleanupRequest {
        CleanupRequest {
            rule: rule.to_owned(),
            kind,
            options,
            cancel: svalnir_agent::scan::CancellationToken::new(),
            selection: None,
            worktree: None,
        }
    }

    #[test]
    fn a_proposed_rule_is_refused_with_its_code() {
        let result = proposal(
            &request(
                "homebrew.cleanup",
                PlanKind::Owner,
                CleanupOptions::default(),
            ),
            true,
        );
        assert!(
            matches!(result, Err(ActionState::Refused { code, .. }) if code == "rule_mode_not_validated")
        );
    }

    #[test]
    fn a_clear_plan_needs_the_consent() {
        for (rule, kind) in [
            ("go.build-cache", PlanKind::Owner),
            ("cargo.registry-cache", PlanKind::Evict),
        ] {
            let without = proposal(&request(rule, kind, CleanupOptions::default()), true);
            assert!(
                matches!(without, Err(ActionState::Refused { code, .. }) if code == "clear_not_included"),
                "{rule}"
            );
            let with = proposal(
                &request(
                    rule,
                    kind,
                    CleanupOptions {
                        include_clear: true,
                        ..CleanupOptions::default()
                    },
                ),
                true,
            )
            .expect("plan");
            assert!(with.clear, "{rule}");
        }
    }

    #[test]
    fn with_no_agent_no_plan_is_made() {
        let result = proposal(
            &request(
                "project.dependency-directory",
                PlanKind::Evict,
                CleanupOptions::default(),
            ),
            false,
        );
        assert_eq!(
            result.err(),
            Some(ActionState::Unavailable(Unavailable::NoAgent))
        );
    }

    #[test]
    fn a_unit_with_a_repository_is_left_out_as_the_discovery_leaves_it_out() {
        let plan = proposal(
            &request(
                "project.dependency-directory",
                PlanKind::Evict,
                CleanupOptions::default(),
            ),
            true,
        )
        .expect("plan");
        assert_eq!(plan.warnings, Vec::<String>::new());
        assert!(!plan.targets.iter().any(|t| t.path.contains("engine")));
        assert!(
            plan.omitted
                .iter()
                .any(|(path, reason)| path.contains("engine") && reason == "nested_repository")
        );
    }

    #[test]
    fn the_options_select_the_targets() {
        let default = proposal(
            &request(
                "project.dependency-directory",
                PlanKind::Evict,
                CleanupOptions::default(),
            ),
            true,
        )
        .expect("plan");
        assert_eq!(default.target_count, 2);
        let wider = proposal(
            &request(
                "project.dependency-directory",
                PlanKind::Evict,
                CleanupOptions {
                    include_active: true,
                    allow_unmarked: false,
                    min_size: Some(100 * MIB),
                    include_clear: false,
                },
            ),
            true,
        )
        .expect("plan");
        // The active project comes in, the small unit goes out, and the busy
        // project and the repository stay out.
        let paths: Vec<&str> = wider.targets.iter().map(|t| t.path.as_str()).collect();
        assert!(paths.iter().any(|p| p.contains("/api/")));
        assert!(!paths.iter().any(|p| p.contains("notes-app")));
        assert!(!paths.iter().any(|p| p.contains("cli-tool")));
    }

    #[test]
    fn each_fixture_rule_has_the_revision_of_the_registry() {
        use svalnir_core::rule::RuleRegistry as _;
        let registry =
            svalnir_agent::rules::ReviewedRules::new().unwrap_or_else(|error| panic!("{error}"));
        for rule in inspections() {
            let known = registry
                .rules()
                .into_iter()
                .find(|known| known.reference.id.as_str() == rule.rule)
                .unwrap_or_else(|| panic!("{} is not a rule of this build", rule.rule));
            assert_eq!(
                known.reference.revision.as_str(),
                rule.revision,
                "{}",
                rule.rule
            );
        }
    }

    #[test]
    fn a_fixture_worktree_plan_has_two_targets_and_a_with_work_plan_needs_the_choice() {
        use crate::actions::cleanup::WorktreeSelection;
        let plan = |path: &str, with_work: bool| {
            let mut request = request(
                "git.linked-worktree",
                PlanKind::Worktree,
                CleanupOptions::default(),
            );
            request.worktree = Some(WorktreeSelection {
                path: std::path::PathBuf::from(path),
                with_work,
            });
            proposal(&request, true)
        };
        let landed = plan(WORKTREE_LANDED, false).unwrap();
        assert_eq!(landed.target_count, 2);
        assert_eq!(landed.estimate, None);
        assert!(!landed.permanent);
        assert!(!landed.worktree.as_ref().unwrap().with_work);
        // A worktree with work needs the explicit choice.
        assert_eq!(
            plan(WORKTREE_WITH_WORK, false).err(),
            Some(ActionState::refused("worktree_has_work"))
        );
        // A worktree whose directory is gone: the record alone.
        let gone = plan(WORKTREE_GONE_RECORD, false).unwrap();
        assert_eq!(gone.target_count, 1);
        assert_eq!(gone.targets[0].path, WORKTREE_GONE_RECORD);
        // Each available row names the path of its plan.
        let rule = worktree_rule();
        assert_eq!(
            rule.units[3].worktree.as_ref().unwrap().plan_path,
            std::path::PathBuf::from(WORKTREE_GONE_RECORD)
        );
        let work = plan(WORKTREE_WITH_WORK, true).unwrap();
        assert!(work.worktree.as_ref().unwrap().with_work);
        assert_eq!(work.worktree.as_ref().unwrap().untracked, ["notes/plan.md"]);
    }
}
