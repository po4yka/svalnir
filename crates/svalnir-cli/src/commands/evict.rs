//! `clean plan --mode evict`: the plan of a manual eviction of the
//! candidates of one reviewed rule.
//!
//! The candidates come from the discovery of the rule
//! ([`svalnir_agent::rules::ReviewedRules::discover_for_eviction`]) and
//! not from a scan. The command reads the filesystem and the process
//! table, and it writes only the sealed plan and the plan document of
//! this client. It removes nothing: `clean apply` hands the plan to the
//! coordinator, which examines each target again.
//!
//! A rule permits this mode only for a layout whose lifecycle state is
//! validated for manual action (`docs/CLEANUP_RULES.md` section 2). Each
//! reviewed rule of this build is `proposed`, so the command refuses each
//! rule with `rule_mode_not_validated` before it reads a directory. A clear
//! rule (`docs/CLEANUP_RULES.md` section 12, "Clear rules") also needs the
//! consent `--include-clear`; with none, the command refuses it with
//! `clear_not_included` after that check.

use serde::Serialize;
use svalnir_agent::client::cleanup::profile::{
    self, CleanupProfile, FreeSpaceTarget, ProfileRule, ProfileSelection,
};
use svalnir_agent::client::cleanup::{
    self, EvictDiscovery, ManualPlanError, ManualPlanInputs, ProjectRoots, RuleSelectionError,
};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::projects::{MiseDiscovery, PROJECT_RULE_ID, SearchRootReport};
use svalnir_agent::rules::{
    DiscoveryCompletion, DiscoveryHost, EvictionCandidate, EvictionDiscovery, ReviewedRules,
    RootResult, SkipReason,
};
use svalnir_agent::scan::CancellationToken;
use svalnir_core::config::ValidatedConfig;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::RuleId;
use svalnir_core::plan::{CleanupEntry, PlanOutcome, SelectionPreset, explain};
use svalnir_core::quantity::Bytes;
use svalnir_core::rule::regret::RegretClass;
use svalnir_core::rule::{Rule, RuleRef};

use super::clean::{self, PlanView};
use super::inspect;
use super::plan_store::RootRecord;
use super::session::{self, ActiveConfig, Now};
use super::{CommandFailure, Invocation};
use crate::cli::CleanPlanArgs;
use crate::environment::Environment;
use crate::host::Host;
use crate::interrupt::Interrupt;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

/// The largest number of skipped units that the result shows for one
/// root.
const SKIPPED_LIMIT: usize = 64;

/// The largest number of entries of one list of `discovery.profile`.
const PROFILE_LIST_LIMIT: usize = 256;

const INTERRUPTED_NOTE: &str =
    "The rule discovery was interrupted, so no plan was made. This command changed no file.";

/// The note of a target that the available capacity reaches now.
const TARGET_REACHED_NOTE: &str = "The available capacity already reaches the target, so no candidate was selected and no plan was made. This command changed no file.";

/// The note of a target that the candidates do not reach.
const TARGET_NOT_REACHED_NOTE: &str = "The candidates do not reach the target: the plan has each of them. The sum is an estimate. Review the plan with `svalnir clean show --plan PLAN_ID`, then apply it with `svalnir clean apply --plan PLAN_ID`.";

/// The time between two checks of the interrupt flag during a discovery.
const INTERRUPT_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The selection preset `name` of this build.
///
/// # Errors
///
/// Returns `unknown_profile` when this build has no preset with the name.
pub(crate) fn profile_of(name: &str) -> Result<&'static CleanupProfile, ErrorBody> {
    profile::profile(name).ok_or_else(|| {
        ErrorBody::new(
            "unknown_profile",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "this build has no selection preset with this name; the presets of this build are `developer`, `low-regret`, and `rebuildable`; the command made no change",
        )
        .with_fields(&["profile"])
    })
}

/// The filter of the plan builder of the preset `name`.
///
/// A preset only filters candidates: it includes the candidates that one
/// of its rules found. A preset that names no rule list includes the
/// candidates of `rule`, the rule of a request of one rule; with no such
/// rule it includes nothing, so each entry of a scan is left out. It
/// cannot add an entry, enable a rule, remove a protection, or grant
/// authority.
///
/// # Errors
///
/// Returns `unknown_profile` when this build has no preset with the name.
pub(crate) fn preset(name: &str, rule: Option<&RuleId>) -> Result<SelectionPreset, ErrorBody> {
    let profile: &CleanupProfile = profile_of(name)?;
    let rules: Vec<RuleId> = match profile.rules {
        Some(ids) => ids.iter().filter_map(|id| RuleId::new(*id).ok()).collect(),
        None => rule.into_iter().cloned().collect(),
    };
    Ok(SelectionPreset {
        name: profile.name.to_owned(),
        rules: Some(rules),
        roots: None,
    })
}

/// One rule of a preset in the result.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProfileRuleView {
    /// The rule identity.
    pub(crate) rule: String,
    /// `selected`, or the stable code of the refusal.
    pub(crate) result: &'static str,
}

/// One candidate of a preset in the result.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ClassedView {
    /// The rule identity.
    pub(crate) rule: String,
    /// The path of the unit.
    pub(crate) path: LosslessPath,
    /// The class of regret.
    pub(crate) class: RegretClass,
    /// The reclaim estimate of the unit.
    pub(crate) estimate: Bytes,
}

impl ClassedView {
    fn list(candidates: &[(RegretClass, EvictionCandidate)]) -> Vec<Self> {
        candidates
            .iter()
            .take(PROFILE_LIST_LIMIT)
            .map(|(class, candidate)| Self {
                rule: candidate.candidate.rule.id.as_str().to_owned(),
                path: candidate.candidate.candidate.path.clone(),
                class: *class,
                estimate: candidate.discovered.measurement.estimate.bytes,
            })
            .collect()
    }
}

/// The free-space target of a request in the result.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TargetView {
    pub(crate) target: Bytes,
    pub(crate) available: Bytes,
    pub(crate) needed: Bytes,
    pub(crate) selected_estimate: Bytes,
    pub(crate) reached: bool,
    pub(crate) statement: &'static str,
}

/// The selection of a preset (`discovery.profile`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProfileView {
    pub(crate) name: &'static str,
    pub(crate) classes: Vec<RegretClass>,
    pub(crate) keep_newest_checkouts: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) rules: Vec<ProfileRuleView>,
    pub(crate) candidates: Vec<ClassedView>,
    pub(crate) not_in_profile: Vec<ClassedView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) beyond_target: Vec<ClassedView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) other_volume: Vec<ClassedView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<TargetView>,
}

impl ProfileView {
    fn new(
        profile: &CleanupProfile,
        rules: Vec<ProfileRuleView>,
        selection: &ProfileSelection,
    ) -> Self {
        Self {
            name: profile.name,
            classes: profile.classes.to_vec(),
            keep_newest_checkouts: profile.keep_newest_checkouts,
            rules,
            candidates: ClassedView::list(&selection.selected),
            not_in_profile: ClassedView::list(&selection.not_in_profile),
            beyond_target: ClassedView::list(&selection.beyond_target),
            other_volume: ClassedView::list(&selection.other_volume),
            target: selection.target.as_ref().map(|outcome| TargetView {
                target: outcome.target.target,
                available: outcome.target.available,
                needed: outcome.needed,
                selected_estimate: outcome.selected_estimate,
                reached: outcome.reached,
                statement: "The sum of the reclaim estimates is an estimate, not a promise of a capacity change.",
            }),
        }
    }

    fn render(&self, out: &mut String) {
        let classes: Vec<&str> = self.classes.iter().map(|class| class.name()).collect();
        put_line!(
            out,
            "  Selection preset: {}   classes {}",
            self.name,
            classes.join(", ")
        );
        if let Some(keep) = self.keep_newest_checkouts {
            put_line!(
                out,
                "  Keeps the newest {keep} checkout(s) of each repository"
            );
        }
        for rule in &self.rules {
            put_line!(out, "  Rule: {}   {}", rule.rule, rule.result);
        }
        for candidate in &self.candidates {
            put_line!(
                out,
                "  Selected: {}   {}   {}   {} (estimate)",
                candidate.class.name(),
                candidate.rule,
                candidate.path.display_label(),
                human_bytes(candidate.estimate.get())
            );
        }
        for candidate in &self.not_in_profile {
            put_line!(
                out,
                "  Not in the preset: {}   {}   {}",
                candidate.class.name(),
                candidate.rule,
                candidate.path.display_label()
            );
        }
        for candidate in &self.beyond_target {
            put_line!(
                out,
                "  After the target: {}   {}",
                candidate.rule,
                candidate.path.display_label()
            );
        }
        for candidate in &self.other_volume {
            put_line!(
                out,
                "  On another volume: {}   {}",
                candidate.rule,
                candidate.path.display_label()
            );
        }
        if let Some(target) = &self.target {
            put_line!(
                out,
                "  Target: {} available   now {}   needed {}   selected {} (an estimate){}",
                human_bytes(target.target.get()),
                human_bytes(target.available.get()),
                human_bytes(target.needed.get()),
                human_bytes(target.selected_estimate.get()),
                if target.reached {
                    ""
                } else {
                    "   the candidates do not reach the target"
                }
            );
        }
    }
}

/// One unit that the discovery of a rule did not accept.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SkippedView {
    /// The unit, below the root.
    pub(crate) relative_entry: LosslessPath,
    /// The reasons, as the stable names of `docs/CLEANUP_RULES.md`
    /// section 13.
    pub(crate) reasons: Vec<SkipReason>,
}

/// What the discovery found at one approved root of the rule.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RootView {
    /// The path of the root. `None` when the home directory or the state
    /// directory of the user is not known.
    pub(crate) path: Option<LosslessPath>,
    /// `examined`, `not_bound`, or `refused`.
    pub(crate) result: &'static str,
    /// The reason of a root that was not bound or that the discovery
    /// refused.
    pub(crate) reason: Option<&'static str>,
    /// How the discovery of the root ended.
    pub(crate) completion: Option<DiscoveryCompletion>,
    /// The units that are not candidates, to a bound.
    pub(crate) skipped: Vec<SkippedView>,
    /// The number of skipped units that are not in `skipped`.
    pub(crate) skipped_omitted: u64,
}

/// The discovery behind an eviction plan.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DiscoveryView {
    /// The exact rule revision of a request of one rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rule: Option<RuleRef>,
    /// The exact rule revisions of a request of a preset with no `--rule`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) rules: Vec<RuleRef>,
    /// False when a discovery stopped at a bound, was interrupted, or
    /// could not resolve its overlaps: the list of candidates is then not
    /// complete.
    pub(crate) complete: bool,
    /// The number of candidates that the rule found. The plan has those
    /// that each check accepts; the explanation has the reason of each
    /// other one.
    pub(crate) candidates: usize,
    /// The number of overlap conflicts between rules.
    pub(crate) conflicts: usize,
    /// The candidates whose age or inactivity the rule did not establish,
    /// with the reasons of the rule, to a bound. The plan leaves each of
    /// them out.
    pub(crate) blocked: Vec<SkippedView>,
    /// The number of blocked candidates that are not in `blocked`.
    pub(crate) blocked_omitted: usize,
    pub(crate) roots: Vec<RootView>,
    /// For `project.dependency-directory`: each root of the request, with
    /// its kind (`search` or `project`) and its source (`configuration`,
    /// `argument`, or `mise` with the configuration file).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) project_roots: Option<Vec<SearchRootReport>>,
    /// For `project.dependency-directory`: the read of the tracked-configs
    /// directory of mise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) mise: Option<MiseDiscovery>,
    /// The candidates that `--min-size` leaves out, to a bound.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) below_minimum_size: Vec<LosslessPath>,
    /// The sum of the shared parts of the complete clone families of the
    /// candidates with no blocker (`docs/RESOURCE_MODEL.md` section 8). It
    /// is not in the estimate and is not a reclaim figure: a modified clone
    /// outside a unit, or a local snapshot, can keep each of those blocks.
    pub(crate) complete_family_shared_bytes: Bytes,
    /// The number of candidates with no blocker whose complete-family
    /// shared bytes are unavailable. They add nothing to the sum.
    pub(crate) complete_family_shared_unavailable: usize,
    /// The selection of the preset, when the request has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) profile: Option<ProfileView>,
    /// The sum of the allocated bytes of the hard-linked objects with a
    /// name outside their unit, of the candidates with no blocker of a
    /// layout with the shared hard-link policy (`docs/CLEANUP_RULES.md`
    /// section 6). The removal of their names returns no storage, so they
    /// are not in the estimate and are not a reclaim figure.
    pub(crate) linked_outside_bytes: Bytes,
}

/// The sum of the bytes of the objects with a name outside their unit, of
/// `candidates`.
fn linked_outside<'a>(candidates: impl Iterator<Item = &'a EvictionCandidate>) -> Bytes {
    Bytes::new(candidates.fold(0_u64, |sum, candidate| {
        sum.saturating_add(candidate.discovered.measurement.linked_outside_bytes.get())
    }))
}

/// The sum of the complete-family shared bytes of `candidates`, and the
/// number of candidates whose value is unavailable.
fn family_shared<'a>(candidates: impl Iterator<Item = &'a EvictionCandidate>) -> (Bytes, usize) {
    let (sum, unavailable): (u64, usize) = candidates.fold(
        (0_u64, 0_usize),
        |(sum, unavailable), candidate| match candidate
            .discovered
            .measurement
            .complete_family_shared_bytes
            .value()
        {
            Some(bytes) => (sum.saturating_add(bytes.get()), unavailable),
            None => (sum, unavailable.saturating_add(1)),
        },
    );
    (Bytes::new(sum), unavailable)
}

impl DiscoveryView {
    pub(crate) fn new(rule: RuleRef, discovery: &EvictionDiscovery) -> Self {
        Self::of(Some(rule), Vec::new(), discovery)
    }

    /// The view of the discovery of the rules of a preset.
    fn of_rules(rules: Vec<RuleRef>, discovery: &EvictionDiscovery) -> Self {
        Self::of(None, rules, discovery)
    }

    fn of(rule: Option<RuleRef>, rules: Vec<RuleRef>, discovery: &EvictionDiscovery) -> Self {
        let lossless = |path: &std::path::PathBuf| LosslessPath::from_path(path).ok();
        let blocked = || {
            discovery
                .candidates
                .iter()
                .filter(|candidate| !candidate.discovered.blockers.is_empty())
        };
        let (complete_family_shared_bytes, complete_family_shared_unavailable): (Bytes, usize) =
            family_shared(
                discovery
                    .candidates
                    .iter()
                    .filter(|candidate| candidate.discovered.blockers.is_empty()),
            );
        Self {
            rule,
            rules,
            complete: discovery.complete,
            candidates: discovery.candidates.len(),
            conflicts: discovery.conflicts.len(),
            blocked: blocked()
                .take(SKIPPED_LIMIT)
                .map(|candidate| SkippedView {
                    relative_entry: candidate.discovered.evidence.relative_entry.clone(),
                    reasons: candidate.discovered.blockers.clone(),
                })
                .collect(),
            blocked_omitted: blocked().count().saturating_sub(SKIPPED_LIMIT),
            roots: discovery
                .roots
                .iter()
                .map(|report| {
                    let path: Option<LosslessPath> = report.path.as_ref().and_then(lossless);
                    match &report.result {
                        RootResult::Examined {
                            completion,
                            skipped,
                            skipped_omitted,
                        } => RootView {
                            path,
                            result: "examined",
                            reason: None,
                            completion: Some(*completion),
                            skipped: skipped
                                .iter()
                                .take(SKIPPED_LIMIT)
                                .map(|unit| SkippedView {
                                    relative_entry: unit.relative_entry.clone(),
                                    reasons: unit.reasons.clone(),
                                })
                                .collect(),
                            skipped_omitted: skipped_omitted.saturating_add(
                                u64::try_from(skipped.len().saturating_sub(SKIPPED_LIMIT))
                                    .unwrap_or(u64::MAX),
                            ),
                        },
                        other => RootView {
                            path,
                            result: match other {
                                RootResult::Refused(_) => "refused",
                                _ => "not_bound",
                            },
                            reason: match other {
                                RootResult::NotBound(problem) => Some(problem.as_str()),
                                RootResult::Refused(reason) => Some(reason),
                                RootResult::OtherVolume => Some("other_volume"),
                                RootResult::NothingKnown => Some("nothing_known"),
                                RootResult::Examined { .. } => None,
                            },
                            completion: None,
                            skipped: Vec::new(),
                            skipped_omitted: 0,
                        },
                    }
                })
                .collect(),
            project_roots: None,
            mise: None,
            below_minimum_size: Vec::new(),
            complete_family_shared_bytes,
            complete_family_shared_unavailable,
            profile: None,
            linked_outside_bytes: linked_outside(
                discovery
                    .candidates
                    .iter()
                    .filter(|candidate| candidate.discovered.blockers.is_empty()),
            ),
        }
    }

    /// The view with the roots of `project.dependency-directory`, the read
    /// of mise, and the candidates that `--min-size` leaves out.
    fn with_projects(
        mut self,
        discovery: &EvictionDiscovery,
        mise: Option<MiseDiscovery>,
        below: &[&EvictionCandidate],
    ) -> Self {
        if let Some(mise) = mise {
            self.mise = Some(mise);
            self.project_roots = Some(discovery.project_roots.clone());
        }
        self.below_minimum_size = below
            .iter()
            .take(SKIPPED_LIMIT)
            .map(|candidate| candidate.candidate.candidate.path.clone())
            .collect();
        // A candidate that `--min-size` leaves out is not in the plan.
        let left_out = |candidate: &EvictionCandidate| {
            below
                .iter()
                .any(|other| other.candidate.candidate.path == candidate.candidate.candidate.path)
        };
        (
            self.complete_family_shared_bytes,
            self.complete_family_shared_unavailable,
        ) =
            family_shared(discovery.candidates.iter().filter(|candidate| {
                candidate.discovered.blockers.is_empty() && !left_out(candidate)
            }));
        self.linked_outside_bytes =
            linked_outside(discovery.candidates.iter().filter(|candidate| {
                candidate.discovered.blockers.is_empty() && !left_out(candidate)
            }));
        self
    }

    pub(crate) fn render(&self, out: &mut String) {
        let names: Vec<String> = self
            .rule
            .iter()
            .chain(&self.rules)
            .map(|rule| format!("{} revision {}", rule.id, rule.revision))
            .collect();
        put_line!(out, "\nRule discovery: {}", names.join(", "));
        put_line!(
            out,
            "  Candidates found: {}{}",
            self.candidates,
            if self.complete {
                ""
            } else {
                "   (the discovery is not complete)"
            }
        );
        let names = |reasons: &[SkipReason]| -> String {
            reasons
                .iter()
                .map(|reason| {
                    serde_json::to_value(reason)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default()
                })
                .collect::<Vec<String>>()
                .join(", ")
        };
        for unit in &self.blocked {
            put_line!(
                out,
                "  Not eligible now: {}   {}",
                unit.relative_entry.display_label(),
                names(&unit.reasons)
            );
        }
        if self.blocked_omitted > 0 {
            put_line!(out, "  ... and {} more", self.blocked_omitted);
        }
        if self.complete_family_shared_bytes > Bytes::ZERO {
            put_line!(
                out,
                "  Shared in complete clone families: {}   not in the estimate; a modified clone outside a unit or a local snapshot can keep these blocks",
                human_bytes(self.complete_family_shared_bytes.get())
            );
        }
        if self.linked_outside_bytes > Bytes::ZERO {
            put_line!(
                out,
                "  Linked from outside the units: {}   not in the estimate; these files have another name, for example in the store of a package manager, which keeps them",
                human_bytes(self.linked_outside_bytes.get())
            );
        }
        for root in &self.roots {
            let path: String = root
                .path
                .as_ref()
                .map_or_else(|| "(not resolved)".to_owned(), LosslessPath::display_label);
            if let Some(reason) = root.reason {
                put_line!(out, "  Root: {path}   {}: {reason}", root.result);
            } else {
                put_line!(out, "  Root: {path}   {}", root.result);
            }
            for unit in &root.skipped {
                put_line!(
                    out,
                    "    Not a candidate: {}   {}",
                    unit.relative_entry.display_label(),
                    names(&unit.reasons)
                );
            }
            if root.skipped_omitted > 0 {
                put_line!(out, "    ... and {} more", root.skipped_omitted);
            }
        }
        if let Some(profile) = &self.profile {
            profile.render(out);
        }
    }
}

pub(super) fn registry_unavailable() -> ErrorBody {
    ErrorBody::new(
        "rule_registry_unavailable",
        ErrorFamily::Native,
        ErrorStage::Dispatch,
        "the rule registry of this build is not usable; the command made no change",
    )
}

/// The rule revision of `--rule` of the registry, when one of its layouts
/// is validated for manual eviction. A clear rule also needs the consent of
/// `--include-clear`. The checks are the shared ones of
/// [`cleanup::evict_rule`]; this function gives their messages.
fn selected_rule<'a>(
    registry: &'a ReviewedRules,
    arguments: &CleanPlanArgs,
) -> Result<&'a Rule, ErrorBody> {
    let name: &str = arguments.rule.as_deref().unwrap_or_default();
    cleanup::evict_rule(registry, name, arguments.include_clear).map_err(rule_selection_error)
}

/// The error of a rule that the checks of [`cleanup::evict_rule`] refuse.
fn rule_selection_error(error: RuleSelectionError) -> ErrorBody {
    match error {
        RuleSelectionError::InspectionOnly => ErrorBody::new(
            "rule_inspection_only",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the rule has the inspection mode only and no removal mode, so no lifecycle state permits a plan of it; use `svalnir clean inspect --rule RULE_ID`; the command made no change",
        )
        .with_fields(&["rule", "mode"]),
        RuleSelectionError::UnknownRule
        | RuleSelectionError::OwnerOperationNotAvailable
        | RuleSelectionError::SelectionNotValid => {
            ErrorBody::new(
                "unknown_rule",
                ErrorFamily::Request,
                ErrorStage::Arguments,
                "the rule registry of this build has no rule with this ID; the command made no change",
            )
            .with_fields(&["rule"])
        }
        RuleSelectionError::ModeNotValidated => ErrorBody::new(
            "rule_mode_not_validated",
            ErrorFamily::Eligibility,
            ErrorStage::Admission,
            "the rule has no recorded validation for manual eviction, so the `evict` mode is not permitted for it; the command made no change",
        )
        .with_fields(&["rule", "mode"]),
        // A clear rule removes data that a project can use now: the user
        // consents to it with the flag, before a directory is read. The
        // code is the one of a clear owner command of the `owner` mode.
        RuleSelectionError::ClearNotIncluded => ErrorBody::new(
            "clear_not_included",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the rule is a clear rule: it removes the contents of a cache directory of the producer, also data that a project uses now, so the next build downloads it again; add `--include-clear` to plan it; the command made no change",
        )
        .with_fields(&["rule", "include_clear"]),
    }
}

/// Sets `finished` when it is dropped, so that the interrupt thread ends
/// also when the discovery panics.
struct Finish<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Runs the shared discovery of `rules` ([`profile::discover_rules`]) and
/// stops it when the user interrupts.
fn discover(
    registry: &ReviewedRules,
    rules: &[&Rule],
    host: &DiscoveryHost,
    environment: &Environment,
    options: &EvictDiscovery<'_>,
) -> EvictionDiscovery {
    use std::sync::atomic::{AtomicBool, Ordering};

    let interrupt: &Interrupt = &environment.interrupt;
    interrupt.arm();
    let cancel = CancellationToken::new();
    let finished = AtomicBool::new(false);
    let evidence = environment.seams.discovery_environment();
    std::thread::scope(|scope| {
        // With no thread for the interrupt, the discovery still runs to
        // its bounds; it then does not stop at an interrupt.
        drop(
            std::thread::Builder::new()
                .name("svalnir-interrupt".to_owned())
                .spawn_scoped(scope, || {
                    while !finished.load(Ordering::SeqCst) {
                        if interrupt.is_requested() {
                            cancel.cancel();
                            return;
                        }
                        std::thread::sleep(INTERRUPT_POLL);
                    }
                }),
        );
        let _finish = Finish(&finished);
        profile::discover_rules(registry, rules, host, evidence.as_ref(), options, &cancel)
    })
}

/// The roots of the request of `project.dependency-directory`: the
/// configuration, `--root`, and mise. `None` for each other rule.
///
/// # Errors
///
/// Returns the error of [`inspect::project_roots`], or `no_search_roots`
/// when the request has no root.
fn request_roots(
    arguments: &CleanPlanArgs,
    environment: &Environment,
    rule: &Rule,
    config: &ValidatedConfig,
    locations: &ProtectedLocations,
) -> Result<Option<ProjectRoots>, ErrorBody> {
    if rule.reference.id.as_str() != PROJECT_RULE_ID {
        return Ok(None);
    }
    let roots: ProjectRoots =
        inspect::project_roots(environment, config, &arguments.projects, locations, true)?;
    if roots.roots.is_empty() {
        return Err(inspect::no_search_roots());
    }
    Ok(Some(roots))
}

/// The error of a manual plan that the shared builder did not make.
pub(crate) fn manual_plan_error(error: &ManualPlanError) -> ErrorBody {
    match error {
        ManualPlanError::Identity => session::identity_error(),
        ManualPlanError::Build(error) => clean::plan_error(error),
    }
}

/// The cleanup roots of the plan document: the binding of each root that
/// a target of the plan binds.
fn root_records(discovery: &EvictionDiscovery, outcome: &PlanOutcome) -> Vec<RootRecord> {
    let bound: std::collections::BTreeSet<&svalnir_core::id::RootId> = outcome
        .plan
        .iter()
        .flat_map(|plan| &plan.targets)
        .filter_map(|target| match &target.binding {
            svalnir_core::action::TargetBinding::File(file) => Some(&file.root_id),
            _ => None,
        })
        .collect();
    discovery
        .bound_roots
        .iter()
        .filter(|root| bound.contains(&root.binding.root_id))
        .filter_map(|root| {
            Some(RootRecord {
                root_id: root.binding.root_id.clone(),
                path: LosslessPath::from_path(&root.binding.path).ok()?,
                object: root.object,
                volume: root.volume.clone(),
            })
        })
        .collect()
}

/// The project roots of a request that has `project.dependency-directory`
/// among `rules`: `None` with no such rule.
///
/// # Errors
///
/// Returns the error of [`request_roots`].
fn roots_for(
    arguments: &CleanPlanArgs,
    environment: &Environment,
    rules: &[&Rule],
    config: &ValidatedConfig,
    locations: &ProtectedLocations,
) -> Result<Option<ProjectRoots>, ErrorBody> {
    match rules
        .iter()
        .find(|rule| rule.reference.id.as_str() == PROJECT_RULE_ID)
    {
        Some(rule) => request_roots(arguments, environment, rule, config, locations),
        None => Ok(None),
    }
}

/// The candidates of one request for the plan builder, with the
/// selection of a preset.
struct Selected {
    /// The candidates for the plan builder.
    candidates: Vec<EvictionCandidate>,
    /// The candidates that `--min-size` leaves out.
    below_minimum: Vec<EvictionCandidate>,
    /// The selection of a preset.
    profile: Option<ProfileSelection>,
}

/// Selects the candidates of a discovery: with a preset, by its classes in
/// the order of regret and to the target; with none, by `--min-size` only.
fn select_candidates(
    registry: &ReviewedRules,
    profile: Option<&CleanupProfile>,
    discovery: &EvictionDiscovery,
    min_size: Option<Bytes>,
    target: Option<FreeSpaceTarget>,
) -> Selected {
    let Some(profile) = profile else {
        let (candidates, below_minimum) = cleanup::split_min_size(&discovery.candidates, min_size);
        return Selected {
            candidates,
            below_minimum,
            profile: None,
        };
    };
    let selection: ProfileSelection = profile::select_for_profile(
        registry,
        profile,
        discovery.candidates.clone(),
        min_size,
        target,
    );
    Selected {
        candidates: selection
            .selected
            .iter()
            .map(|(_, candidate)| candidate.clone())
            .collect(),
        below_minimum: selection
            .below_minimum
            .iter()
            .map(|(_, candidate)| candidate.clone())
            .collect(),
        profile: Some(selection),
    }
}

/// The free-space target of `--until-available`: the available capacity
/// of the startup data volume now.
///
/// # Errors
///
/// Returns `capacity_unavailable` when the volume or its available
/// capacity cannot be read.
fn free_space_target(
    environment: &Environment,
    host: &Host,
    target: Bytes,
) -> Result<FreeSpaceTarget, ErrorBody> {
    let unavailable = || {
        ErrorBody::new(
            "capacity_unavailable",
            ErrorFamily::Evidence,
            ErrorStage::Dispatch,
            "the available capacity of the startup data volume cannot be read now, so no candidate can be selected to the target; the command made no change",
        )
        .with_fields(&["until_available"])
    };
    let (available, volume) = environment
        .seams
        .available_capacity(host)
        .ok_or_else(unavailable)?;
    Ok(FreeSpaceTarget {
        target,
        available,
        volume,
    })
}

/// The refusal of the rules of a preset when none is left: the error of
/// the first refusal.
fn no_rule_left(rules: &[ProfileRule<'_>], no_roots: bool) -> ErrorBody {
    rules.iter().find_map(|rule| rule.rule.err()).map_or_else(
        || {
            if no_roots {
                inspect::no_search_roots()
            } else {
                rule_selection_error(RuleSelectionError::UnknownRule)
            }
        },
        rule_selection_error,
    )
}

/// The rules of a request, each checked before a directory is read.
struct RequestRules<'a> {
    /// The rules whose discovery runs.
    rules: Vec<&'a Rule>,
    /// Each rule of a preset with no `--rule`, with its result.
    named: Option<Vec<ProfileRule<'a>>>,
    /// The filter of the plan builder of a preset with `--rule`.
    preset: Option<SelectionPreset>,
}

/// Whether the request has an option of `project.dependency-directory`.
fn has_project_options(arguments: &CleanPlanArgs) -> bool {
    !arguments.projects.roots.is_empty()
        || arguments.projects.no_mise
        || arguments.include_active
        || arguments.allow_unmarked
        || arguments.min_size.is_some()
}

/// The rule of `--rule`, or the rules of the preset that its checks
/// permit. Reads nothing.
///
/// # Errors
///
/// Returns the refusal of `--rule`, the first refusal of a preset with no
/// permitted rule, and `option_not_accepted` for an option of
/// `project.dependency-directory` that no rule of the preset uses.
fn request_rules<'a>(
    registry: &'a ReviewedRules,
    arguments: &CleanPlanArgs,
    profile: Option<&CleanupProfile>,
) -> Result<RequestRules<'a>, ErrorBody> {
    let (Some(profile), None) = (profile, arguments.rule.as_deref()) else {
        let rule: &Rule = selected_rule(registry, arguments)?;
        let preset: Option<SelectionPreset> = profile
            .map(|profile| preset(profile.name, Some(&rule.reference.id)))
            .transpose()?;
        return Ok(RequestRules {
            rules: vec![rule],
            named: None,
            preset,
        });
    };
    let named: Vec<ProfileRule<'a>> =
        profile::profile_rules(registry, profile, arguments.include_clear);
    let rules: Vec<&Rule> = named.iter().filter_map(|rule| rule.rule.ok()).collect();
    if rules.is_empty() {
        return Err(no_rule_left(&named, false));
    }
    let project: bool = rules
        .iter()
        .any(|rule| rule.reference.id.as_str() == PROJECT_RULE_ID);
    if has_project_options(arguments) && !project {
        return Err(inspect::option_not_accepted());
    }
    Ok(RequestRules {
        rules,
        named: Some(named),
        preset: None,
    })
}

/// The result of each rule of a preset.
fn rule_views(named: Option<&[ProfileRule<'_>]>) -> Vec<ProfileRuleView> {
    named.map_or_else(Vec::new, |named| {
        named
            .iter()
            .map(|rule| ProfileRuleView {
                rule: rule.id.clone(),
                result: rule.rule.err().map_or("selected", RuleSelectionError::code),
            })
            .collect()
    })
}

/// The project roots of the request. A preset with no `--rule` drops
/// `project.dependency-directory` when the request has no root for it, and
/// fails only when no rule is left; a request of that rule alone fails.
///
/// # Errors
///
/// Returns the error of [`roots_for`].
fn project_roots_of(
    arguments: &CleanPlanArgs,
    environment: &Environment,
    request: &mut RequestRules<'_>,
    views: &mut [ProfileRuleView],
    config: &ValidatedConfig,
    locations: &ProtectedLocations,
) -> Result<Option<ProjectRoots>, ErrorBody> {
    match roots_for(arguments, environment, &request.rules, config, locations) {
        Ok(roots) => Ok(roots),
        Err(error) if request.named.is_some() && &*error.code == "no_search_roots" => {
            request
                .rules
                .retain(|rule| rule.reference.id.as_str() != PROJECT_RULE_ID);
            for view in views.iter_mut() {
                if view.rule == PROJECT_RULE_ID {
                    view.result = "no_search_roots";
                }
            }
            if request.rules.is_empty() {
                return Err(no_rule_left(request.named.as_deref().unwrap_or(&[]), true));
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The note of the result.
fn note_of(
    interrupted: bool,
    has_plan: bool,
    selection: Option<&ProfileSelection>,
) -> &'static str {
    let target = selection.and_then(|selection| selection.target.as_ref());
    if interrupted {
        INTERRUPTED_NOTE
    } else if target.is_some_and(|outcome| outcome.needed == Bytes::ZERO) {
        TARGET_REACHED_NOTE
    } else if has_plan && target.is_some_and(|outcome| !outcome.reached) {
        TARGET_NOT_REACHED_NOTE
    } else if has_plan {
        clean::PLAN_NOTE
    } else {
        clean::EMPTY_PLAN_NOTE
    }
}

impl Selected {
    /// Whether the available capacity reaches the target of the request
    /// now, so that no candidate is selected.
    fn target_reached_now(&self) -> bool {
        self.profile
            .as_ref()
            .and_then(|selection| selection.target.as_ref())
            .is_some_and(|outcome| outcome.needed == Bytes::ZERO)
    }
}

/// The protected locations and the discovery host of a manual request.
fn discovery_host_of(
    environment: &Environment,
    config: &ValidatedConfig,
) -> (ProtectedLocations, DiscoveryHost) {
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let mut host: DiscoveryHost =
        DiscoveryHost::manual(session::current_uid(), locations.clone(), config);
    host.full_disk_access = environment.seams.full_disk_access();
    (locations, host)
}

/// The plan of the entries of a request: of one rule, or of the rules of
/// a preset.
///
/// # Errors
///
/// Returns the error of the plan builder.
fn build_outcome(
    registry: &ReviewedRules,
    request: &RequestRules<'_>,
    entries: &[CleanupEntry],
    inputs: &ManualPlanInputs<'_>,
) -> Result<PlanOutcome, ErrorBody> {
    match (request.named.is_some(), request.rules.as_slice()) {
        (false, [rule]) => {
            cleanup::build_eviction_plan(registry, rule, entries, request.preset.as_ref(), inputs)
        }
        _ => profile::build_rules_plan(registry, &request.rules, entries, inputs),
    }
    .map_err(|error| manual_plan_error(&error))
}

/// The discovery of the result, with the selection of a preset.
fn discovery_view_of(
    request: &RequestRules<'_>,
    discovery: &EvictionDiscovery,
    profile: Option<(&CleanupProfile, &ProfileSelection)>,
    views: Vec<ProfileRuleView>,
    mise: Option<MiseDiscovery>,
    below_minimum: &[EvictionCandidate],
) -> DiscoveryView {
    let references = request.rules.iter().map(|rule| rule.reference.clone());
    let mut view: DiscoveryView = if request.named.is_some() {
        DiscoveryView::of_rules(references.collect(), discovery)
    } else {
        DiscoveryView::of(references.take(1).next(), Vec::new(), discovery)
    };
    let below: Vec<&EvictionCandidate> = below_minimum.iter().collect();
    view = view.with_projects(discovery, mise, &below);
    view.profile = profile.map(|(profile, selection)| ProfileView::new(profile, views, selection));
    view
}

/// The result of a plan with no discovery and the note of an empty plan.
fn empty_view(outcome: &PlanOutcome, now: &Now, roots: Vec<RootRecord>) -> PlanView {
    let has_plan: bool = outcome.plan.is_some();
    PlanView {
        scan_id: None,
        explanation: explain(outcome, &now.clock),
        stale_entries: Vec::new(),
        operation_id: None,
        cleanup_roots: roots.into_iter().map(|root| root.path).collect(),
        has_plan_document: has_plan,
        plan_document: if has_plan { "used" } else { "absent" },
        discovery: None,
        owner: None,
        repository_warnings: Vec::new(),
        worktree: None,
        duplicates: None,
        note: clean::EMPTY_PLAN_NOTE,
    }
}

pub(crate) fn plan(
    arguments: &CleanPlanArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let registry: ReviewedRules = environment
        .seams
        .rule_registry()
        .map_err(|_| registry_unavailable())?;
    let profile: Option<&'static CleanupProfile> =
        arguments.profile.as_deref().map(profile_of).transpose()?;
    let mut request: RequestRules<'_> = request_rules(&registry, arguments, profile)?;

    let host: Host = Host::open()?;
    let now: Now = Now::read(&host)?;
    let mut journal: OperationJournal = session::open_journal(environment)?;
    let authority = session::read_authority(&journal)?;
    let ActiveConfig { active, config, .. } = session::active_config(&journal, &authority.state)?;

    let (locations, discovery_host): (ProtectedLocations, DiscoveryHost) =
        discovery_host_of(environment, &config);
    let mut views: Vec<ProfileRuleView> = rule_views(request.named.as_deref());
    let project_roots: Option<ProjectRoots> = project_roots_of(
        arguments,
        environment,
        &mut request,
        &mut views,
        &config,
        &locations,
    )?;
    let rules: &[&Rule] = &request.rules;
    let target: Option<FreeSpaceTarget> = arguments
        .until_available
        .map(|target| free_space_target(environment, &host, target))
        .transpose()?;
    let discovery: EvictionDiscovery = discover(
        &registry,
        rules,
        &discovery_host,
        environment,
        &EvictDiscovery {
            config: &config,
            roots: project_roots.as_ref().map(|roots| &roots.roots),
            include_active: arguments.include_active,
            allow_unmarked: arguments.allow_unmarked,
            keep_newest_checkouts: profile.and_then(|profile| profile.keep_newest_checkouts),
        },
    );
    // An interrupted discovery has a part of the candidates. No plan is
    // made from a part: the result has the discovery and no target.
    let interrupted: bool = environment.interrupt.is_requested();

    // A preset and `--min-size` only filter: a candidate that they leave
    // out is not given to the plan builder, and the result names it.
    let mut selected: Selected =
        select_candidates(&registry, profile, &discovery, arguments.min_size, target);
    let target_reached_now: bool = selected.target_reached_now();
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
    let entries: Vec<CleanupEntry> = if interrupted || target_reached_now {
        Vec::new()
    } else {
        cleanup::eviction_entries(&selected.candidates, &inputs)
            .map_err(|error| manual_plan_error(&error))?
    };
    let outcome: PlanOutcome = build_outcome(&registry, &request, &entries, &inputs)?;
    // The target counts what the sealed plan has: the plan builder can
    // leave a selected candidate out.
    if let Some(selection) = selected.profile.as_mut() {
        profile::confirm_target(selection, &outcome);
    }
    let roots: Vec<RootRecord> = root_records(&discovery, &outcome);
    let has_plan: bool = outcome.plan.is_some();
    clean::store_plan(&mut journal, environment, &outcome, roots.clone())?;
    let discovery_view: DiscoveryView = discovery_view_of(
        &request,
        &discovery,
        profile.zip(selected.profile.as_ref()),
        views,
        project_roots.map(|roots| roots.mise),
        &selected.below_minimum,
    );
    let view: PlanView = PlanView {
        discovery: Some(discovery_view),
        note: note_of(interrupted, has_plan, selected.profile.as_ref()),
        ..empty_view(&outcome, &now, roots)
    };
    invocation.emit(Kind::Report, &view, PlanView::render)?;
    Ok(if interrupted {
        ExitStatus::Interrupted
    } else {
        ExitStatus::Success
    })
}
