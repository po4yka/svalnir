use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use super::context::{
    PlanBatch, PlanBuildError, PlanContext, PlanOutcome, PlanParts, PlanPreview, SizeEstimate,
    TargetPreview,
};
use super::mode::{CleanupMode, PlanMode};
use super::paths::{
    Components, PathSet, components, is_canonical, is_canonical_relative, joins_to,
};
use super::reason::{Omission, OmissionReason, push_reason};
use crate::action::{
    AdmittedRepository, DuplicateBinding, DuplicateTarget, ErrorFamily, Escalation, ExecutorRole,
    FileBinding, FileObjectType, MAX_PLAN_TARGETS, Plan, PlanContent, PlanError, PlanLimits,
    PlanTarget, PlannedStep, TargetBinding, WorkCharge,
};
use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{DuplicateResultId, MountId, RootId, RuleId, StepId, TargetId, VolumeId};
use crate::policy::ProtectionFact;
use crate::process::Uid;
use crate::quantity::{EntryCount, Nanoseconds};
use crate::rule::{
    CandidateEligibility, Fact, HardLinkPolicy, Rule, RuleCandidate, RuleMode, RuleRef, RuleRefusal,
};

pub const MAX_SELECTED_ENTRIES: usize = MAX_PLAN_TARGETS;

#[derive(Debug, Clone, Copy)]
pub enum ModeSelection<'a> {
    DuplicateTrash,
    Scanned {
        permanent: bool,
        started: crate::time::WallTime,
        measure:
            fn(&FileBinding, Option<&LosslessPath>, crate::time::WallTime) -> Option<ContentDigest>,
    },
    Evict {
        rule: Result<&'a Rule, RuleRefusal>,
    },
    EvictRules {
        rules: &'a [Result<&'a Rule, RuleRefusal>],
    },
}

impl ModeSelection<'_> {
    pub const fn mode(&self) -> CleanupMode {
        match self {
            Self::DuplicateTrash
            | Self::Scanned {
                permanent: false, ..
            } => CleanupMode::Trash,
            Self::Scanned {
                permanent: true, ..
            } => CleanupMode::Permanent,
            Self::Evict { .. } | Self::EvictRules { .. } => CleanupMode::Evict,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvidence {
    pub tree_digest: Option<ContentDigest>,
    pub rule: RuleRef,
    pub layout: String,
    pub eligibility: CandidateEligibility,
}

impl RuleEvidence {
    pub fn of(candidate: &RuleCandidate, tree_digest: Option<ContentDigest>) -> Self {
        Self {
            tree_digest,
            rule: candidate.rule.clone(),
            layout: candidate.layout.clone(),
            eligibility: candidate.eligibility.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupEntry {
    pub target_id: TargetId,
    pub step_id: StepId,
    pub path: LosslessPath,
    pub root_id: RootId,
    pub root_path: LosslessPath,
    pub root_object: FileObjectEvidence,
    pub relative_entry: LosslessPath,
    pub volume_id: VolumeId,
    pub mount_id: MountId,
    pub object_type: FileObjectType,
    pub owner: Option<Uid>,
    pub object: Option<FileObjectEvidence>,
    pub link_count: Option<EntryCount>,
    pub charge: Option<WorkCharge>,
    pub estimate: SizeEstimate,
    pub hard_protection: ProtectionFact,
    pub resolved_paths: Vec<LosslessPath>,
    pub rule: Option<RuleEvidence>,
    pub repositories: Vec<AdmittedRepository>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionPreset {
    pub name: String,
    pub rules: Option<Vec<RuleId>>,
    pub roots: Option<Vec<RootId>>,
}

impl SelectionPreset {
    fn includes(&self, entry: &CleanupEntry) -> bool {
        let rule_included: bool = self.rules.as_ref().is_none_or(|rules| {
            entry
                .rule
                .as_ref()
                .is_some_and(|evidence| rules.contains(&evidence.rule.id))
        });
        let root_included: bool = self
            .roots
            .as_ref()
            .is_none_or(|roots| roots.contains(&entry.root_id));
        rule_included && root_included
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupLimits {
    pub plan: WorkCharge,
    pub batch: WorkCharge,
    pub execution_deadline: Nanoseconds,
    pub verification_window: Nanoseconds,
}

#[derive(Debug, Clone, Copy)]
pub struct CleanupRequest<'a> {
    pub mode: ModeSelection<'a>,
    pub entries: &'a [CleanupEntry],
    pub preset: Option<&'a SelectionPreset>,
    pub limits: CleanupLimits,
}

struct Eligible<'a> {
    entry: &'a CleanupEntry,
    charge: WorkCharge,
    owner: Uid,
    path: Components,
}

impl Eligible<'_> {
    fn rule_id(&self) -> Option<&str> {
        self.entry
            .rule
            .as_ref()
            .map(|evidence| evidence.rule.id.as_str())
    }
}

struct RuleChecks<'a> {
    rule: &'a Rule,
    descendants: PathSet,
}

struct RuleSet<'a> {
    rules: BTreeMap<&'a str, RuleChecks<'a>>,
}

impl RuleSet<'_> {
    fn of(&self, entry: &CleanupEntry) -> Option<&RuleChecks<'_>> {
        let evidence: &RuleEvidence = entry.rule.as_ref()?;
        self.rules
            .get(evidence.rule.id.as_str())
            .filter(|checks| checks.rule.reference == evidence.rule)
    }

    fn ceilings(&self) -> BTreeMap<&str, WorkCharge> {
        self.rules
            .iter()
            .map(|(id, checks)| (*id, checks.rule.budget.per_pass))
            .collect()
    }
}

struct EntryChecks<'a> {
    principal: Uid,
    excluded: PathSet,
    preset: Option<&'a SelectionPreset>,
    rule: Option<RuleSet<'a>>,
}

impl EntryChecks<'_> {
    fn reasons(&self, entry: &CleanupEntry) -> Vec<OmissionReason> {
        use OmissionReason as Reason;
        let mut reasons: Vec<Reason> = Vec::new();
        let mut add = |reason: Reason| push_reason(&mut reasons, reason);

        if entry.hard_protection == ProtectionFact::Protected {
            add(Reason::HardProtected);
        }
        if self.excluded.overlaps(&entry.path)
            || entry
                .resolved_paths
                .iter()
                .any(|form| self.excluded.overlaps(form))
        {
            add(Reason::ExcludedPath);
        }
        if entry.owner.is_some_and(|owner| owner != self.principal) {
            add(Reason::OtherUser);
        }
        if !entry.object_type.is_recognized() {
            add(Reason::ObjectTypeNotSupported);
        }
        if self.preset.is_some_and(|preset| !preset.includes(entry)) {
            add(Reason::NotInPreset);
        }
        if let Some(set) = &self.rule {
            Self::rule_reasons(set.of(entry), entry, &mut add);
        }
        if entry
            .charge
            .is_some_and(|charge| charge.items == EntryCount::ZERO)
        {
            add(Reason::NoItems);
        }

        if self.excluded.unresolved {
            add(Reason::HomeDirectoryUnknown);
        }
        let path_agrees: bool = is_canonical(&entry.path)
            && is_canonical(&entry.root_path)
            && is_canonical_relative(&entry.relative_entry)
            && joins_to(&entry.path, &entry.root_path, &entry.relative_entry);
        if !path_agrees {
            add(Reason::PathNotCanonical);
        }
        if entry.hard_protection == ProtectionFact::Unknown {
            add(Reason::ProtectionUnknown);
        }
        if entry.owner.is_none() {
            add(Reason::OwnerUnknown);
        }
        if self
            .rule
            .as_ref()
            .and_then(|set| set.of(entry))
            .is_some_and(|checks| Self::skips_links(checks, entry))
            && entry.link_count.is_none()
        {
            add(Reason::LinkCountUnknown);
        }
        if let (Some(_), Some(evidence)) = (&self.rule, &entry.rule) {
            for (predicate, fact) in evidence.eligibility.facts() {
                if !matches!(fact, Fact::Satisfied | Fact::NotSatisfied) {
                    add(Reason::EligibilityUnknown { predicate });
                }
            }
        }
        if entry.charge.is_none() {
            add(Reason::WorkChargeUnknown);
        }
        if let (Some(checks), Some(charge)) = (
            self.rule.as_ref().and_then(|set| set.of(entry)),
            entry.charge,
        ) && !charge.fits_in(&checks.rule.budget.per_candidate)
        {
            add(Reason::ExceedsCandidateCeiling);
        }
        reasons
    }

    fn skips_links(checks: &RuleChecks<'_>, entry: &CleanupEntry) -> bool {
        checks.rule.exclusions.skip_hard_linked
            && !matches!(entry.object_type, FileObjectType::Directory)
    }

    fn rule_reasons(
        checks: Option<&RuleChecks<'_>>,
        entry: &CleanupEntry,
        add: &mut impl FnMut(OmissionReason),
    ) {
        use OmissionReason as Reason;
        let (Some(checks), Some(evidence)) = (checks, entry.rule.as_ref()) else {
            add(Reason::RuleNotSelected);
            return;
        };
        let rule: &Rule = checks.rule;
        match rule.permits(&evidence.layout, &RuleMode::ManualEviction) {
            Ok(()) => {}
            Err(RuleRefusal::UnknownLayout) => add(Reason::LayoutNotSupported),
            Err(
                RuleRefusal::ModeNotValidated
                | RuleRefusal::UnknownRule
                | RuleRefusal::UnknownRevision,
            ) => add(Reason::ModeNotValidated),
        }
        if !rule
            .exclusions
            .supported_object_types
            .contains(&entry.object_type)
        {
            add(Reason::ObjectTypeNotSupported);
        }
        if checks.descendants.overlaps(&entry.relative_entry) {
            add(Reason::RuleExclusion);
        }
        if Self::skips_links(checks, entry)
            && entry
                .link_count
                .is_some_and(|count| count != EntryCount::new(1))
        {
            add(Reason::RuleExclusion);
        }
        for (predicate, fact) in evidence.eligibility.facts() {
            if matches!(fact, Fact::NotSatisfied) {
                add(Reason::EligibilityNotSatisfied { predicate });
            }
        }
    }
}

fn omission(entry: &CleanupEntry, reasons: Vec<OmissionReason>) -> Omission {
    Omission {
        target_id: entry.target_id.clone(),
        path: Some(entry.path.clone()),
        reasons,
        charge: entry.charge,
        estimate: entry.estimate,
    }
}

fn check_request(request: &CleanupRequest<'_>) -> Result<(), PlanBuildError> {
    let count: usize = request.entries.len();
    if count > MAX_SELECTED_ENTRIES {
        return Err(PlanBuildError::TooManyEntries {
            count,
            limit: MAX_SELECTED_ENTRIES,
        });
    }
    let mut target_ids: BTreeSet<&TargetId> = BTreeSet::new();
    let mut step_ids: BTreeSet<&StepId> = BTreeSet::new();
    for entry in request.entries {
        if !target_ids.insert(&entry.target_id) || !step_ids.insert(&entry.step_id) {
            return Err(PlanBuildError::DuplicateIdentity);
        }
    }
    let mut roots: BTreeMap<&RootId, (&LosslessPath, &FileObjectEvidence)> = BTreeMap::new();
    for entry in request.entries {
        let root = (&entry.root_path, &entry.root_object);
        if *roots.entry(&entry.root_id).or_insert(root) != root {
            return Err(PlanBuildError::RootPath);
        }
    }
    let limits: &CleanupLimits = &request.limits;
    if limits.execution_deadline == Nanoseconds::ZERO
        || limits.verification_window == Nanoseconds::ZERO
    {
        return Err(PlanBuildError::Limits);
    }
    Ok(())
}

fn rule_checks<'a>(mode: &ModeSelection<'a>) -> Result<Option<RuleSet<'a>>, PlanBuildError> {
    let lookups: &[Result<&'a Rule, RuleRefusal>] = match mode {
        ModeSelection::DuplicateTrash | ModeSelection::Scanned { .. } => return Ok(None),
        ModeSelection::Evict { rule } => std::slice::from_ref(rule),
        ModeSelection::EvictRules { rules } => rules,
    };
    if lookups.is_empty() {
        return Err(PlanBuildError::Rule(RuleRefusal::UnknownRule));
    }
    let mut rules: BTreeMap<&'a str, RuleChecks<'a>> = BTreeMap::new();
    for lookup in lookups {
        let rule: &'a Rule = (*lookup).map_err(PlanBuildError::Rule)?;
        if !matches!(rule.executor, ExecutorRole::User) {
            return Err(PlanBuildError::UnsupportedExecutor);
        }
        let checks = RuleChecks {
            rule,
            descendants: PathSet::of_relative(&rule.exclusions.descendants),
        };
        if rules.insert(rule.reference.id.as_str(), checks).is_some() {
            return Err(PlanBuildError::Rule(RuleRefusal::UnknownRevision));
        }
    }
    Ok(Some(RuleSet { rules }))
}

pub fn build_cleanup_plan(
    context: &PlanContext<'_>,
    request: &CleanupRequest<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    if matches!(request.mode, ModeSelection::DuplicateTrash) {
        return Err(PlanBuildError::Plan(PlanError::Binding));
    }
    build(context, request, None)
}

#[derive(Debug, Clone, Copy)]
pub struct DuplicateSelection<'a> {
    pub result_id: &'a DuplicateResultId,
    pub targets: &'a [DuplicateTarget],
}

pub fn build_duplicate_plan(
    context: &PlanContext<'_>,
    request: &CleanupRequest<'_>,
    selection: &DuplicateSelection<'_>,
) -> Result<PlanOutcome, PlanBuildError> {
    if !matches!(request.mode, ModeSelection::DuplicateTrash) {
        return Err(PlanBuildError::Plan(PlanError::Binding));
    }
    build(context, request, Some(selection))
}

fn contains_xcode_build_database(item: &Eligible<'_>) -> bool {
    item.entry.rule.as_ref().is_some_and(|rule| {
        rule.rule.id.as_str() == "xcode.inactive-derived-data"
            && rule.layout == "derived-data-project-v1"
            && item
                .entry
                .relative_entry
                .as_bytes()
                .ends_with(b"/Build/Intermediates.noindex")
    })
}

fn build(
    context: &PlanContext<'_>,
    request: &CleanupRequest<'_>,
    duplicates: Option<&DuplicateSelection<'_>>,
) -> Result<PlanOutcome, PlanBuildError> {
    check_request(request)?;
    context.validity()?;
    context.canonical_authority()?;
    let mode: CleanupMode = request.mode.mode();
    let checks: EntryChecks<'_> = EntryChecks {
        principal: context.principal.uid,
        excluded: PathSet::resolve(
            context.protections.excluded_paths.iter(),
            context.home_directory,
        ),
        preset: request.preset,
        rule: rule_checks(&request.mode)?,
    };

    let mut omitted: Vec<Omission> = Vec::new();
    let eligible: Vec<Eligible<'_>> = examine(&checks, request.entries, &mut omitted);
    let disjoint: Vec<Eligible<'_>> = remove_overlaps(eligible, &mut omitted);
    let rule_ceilings: BTreeMap<&str, WorkCharge> = checks
        .rule
        .as_ref()
        .map_or_else(BTreeMap::new, RuleSet::ceilings);
    let mut included: Vec<Eligible<'_>> = fill(
        disjoint,
        request.limits.plan,
        rule_ceilings,
        &request.limits.batch,
        &mut omitted,
    );
    included.sort_by_key(contains_xcode_build_database);
    omitted.sort_by(|left, right| left.target_id.cmp(&right.target_id));

    let mut preview: PlanPreview = PlanPreview {
        targets: included
            .iter()
            .map(|eligible| TargetPreview {
                target_id: eligible.entry.target_id.clone(),
                path: Some(eligible.entry.path.clone()),
                estimate: eligible.entry.estimate,
            })
            .collect(),
        batches: Vec::new(),
        omitted,
        preset: request.preset.map(|preset| preset.name.clone()),
    };
    let plan: Option<Plan> = if included.is_empty() {
        None
    } else {
        let mut parts: PlanParts =
            plan_parts(&included, mode, checks.rule.as_ref(), &request.limits)?;
        if let ModeSelection::Scanned {
            measure, started, ..
        } = request.mode
        {
            for target in &mut parts.targets {
                if let TargetBinding::File(file) = &mut target.binding {
                    file.tree_digest = Some(
                        measure(file, context.home_directory, started)
                            .ok_or(PlanBuildError::ScanChanged)?,
                    );
                }
            }
        }
        let plan: Plan = match duplicates {
            None => context.seal(parts)?,
            Some(selection) => {
                let records: Vec<DuplicateTarget> = parts
                    .targets
                    .iter()
                    .map(|target| {
                        selection
                            .targets
                            .iter()
                            .find(|record| record.target_id == target.target_id)
                            .cloned()
                            .ok_or(PlanBuildError::Plan(PlanError::Binding))
                    })
                    .collect::<Result<_, _>>()?;
                context.seal_with_duplicates(
                    parts,
                    DuplicateBinding {
                        result_id: selection.result_id.clone(),
                        targets: records,
                    },
                )?
            }
        };
        preview.batches =
            split_batches(&plan, &request.limits.batch).map_err(|_| PlanBuildError::Limits)?;
        Some(plan)
    };
    Ok(PlanOutcome {
        mode: PlanMode::Cleanup(mode),
        plan,
        preview,
    })
}

fn examine<'a>(
    checks: &EntryChecks<'_>,
    entries: &'a [CleanupEntry],
    omitted: &mut Vec<Omission>,
) -> Vec<Eligible<'a>> {
    let mut sorted: Vec<&CleanupEntry> = entries.iter().collect();
    sorted.sort_by(|left, right| left.target_id.cmp(&right.target_id));
    let mut eligible: Vec<Eligible<'a>> = Vec::new();
    for entry in sorted {
        let reasons: Vec<OmissionReason> = checks.reasons(entry);
        match (reasons.is_empty(), entry.charge, entry.owner) {
            (true, Some(charge), Some(owner)) => eligible.push(Eligible {
                entry,
                charge,
                owner,
                path: components(entry.path.as_bytes()),
            }),
            (true, None, _) => {
                omitted.push(omission(entry, vec![OmissionReason::WorkChargeUnknown]));
            }
            (true, _, None) => omitted.push(omission(entry, vec![OmissionReason::OwnerUnknown])),
            (false, _, _) => omitted.push(omission(entry, reasons)),
        }
    }
    eligible
}

fn plan_parts(
    included: &[Eligible<'_>],
    mode: CleanupMode,
    rules: Option<&RuleSet<'_>>,
    limits: &CleanupLimits,
) -> Result<PlanParts, PlanBuildError> {
    let mut total: WorkCharge = WorkCharge::ZERO;
    let mut targets: Vec<PlanTarget> = Vec::with_capacity(included.len());
    let mut steps: Vec<PlannedStep> = Vec::with_capacity(included.len());
    for Eligible {
        entry,
        charge,
        owner,
        ..
    } in included
    {
        total = total.checked_add(*charge).ok_or(PlanBuildError::Limits)?;
        let rule: Option<&Rule> = rules
            .and_then(|set| set.of(entry))
            .map(|checks| checks.rule);
        let layout: Option<&str> = rule
            .and(entry.rule.as_ref())
            .map(|evidence| evidence.layout.as_str());
        targets.push(PlanTarget {
            target_id: entry.target_id.clone(),
            binding: TargetBinding::File(FileBinding {
                restore: None,
                root_id: entry.root_id.clone(),
                root_path: entry.root_path.clone(),
                root_object: entry.root_object,
                relative_entry: entry.relative_entry.clone(),
                volume_id: entry.volume_id.clone(),
                mount_id: entry.mount_id.clone(),
                object_type: entry.object_type.clone(),
                owner: *owner,
                object: entry.object,
                rule: rule.map(|rule| rule.reference.clone()),
                layout: layout.map(str::to_owned),
                charge: *charge,
                repositories: if rule.is_some() {
                    entry.repositories.clone()
                } else {
                    Vec::new()
                },
                tree_digest: rule
                    .and(entry.rule.as_ref())
                    .and_then(|evidence| evidence.tree_digest.clone()),
                hard_links: rule
                    .zip(layout)
                    .map_or(HardLinkPolicy::Refuse, |(rule, layout)| {
                        rule.hard_link_policy(layout)
                    }),
            }),
        });
        steps.push(PlannedStep {
            step_id: entry.step_id.clone(),
            action_class: mode.action_class(),
            target_id: entry.target_id.clone(),
        });
    }
    Ok(PlanParts {
        targets,
        steps,
        limits: PlanLimits {
            work: Some(total),
            execution_deadline: limits.execution_deadline,
            grace: None,
            verification_window: limits.verification_window,
            escalation: Escalation::None,
        },
    })
}

fn is_same_or_inside(path: &[Vec<u8>], parent: &[Vec<u8>]) -> bool {
    path.len() >= parent.len() && path.iter().zip(parent).all(|(left, right)| left == right)
}

fn remove_overlaps<'a>(
    eligible: Vec<Eligible<'a>>,
    omitted: &mut Vec<Omission>,
) -> Vec<Eligible<'a>> {
    let mut by_depth: Vec<(usize, &Eligible<'a>)> = eligible.iter().enumerate().collect();
    by_depth.sort_by_key(|(_, eligible)| eligible.path.len());
    let mut kept: Vec<&Components> = Vec::new();
    let mut objects: BTreeSet<(&VolumeId, FileObjectEvidence)> = BTreeSet::new();
    let mut stays: Vec<bool> = vec![false; eligible.len()];
    for (index, candidate) in by_depth {
        let path: &Components = &candidate.path;
        let overlaps: bool = kept.iter().any(|parent| is_same_or_inside(path, parent));
        let repeats: bool = candidate
            .entry
            .object
            .is_some_and(|object| objects.contains(&(&candidate.entry.volume_id, object)));
        if !overlaps {
            kept.push(path);
        }
        if !overlaps && !repeats {
            if let Some(object) = candidate.entry.object {
                objects.insert((&candidate.entry.volume_id, object));
            }
            if let Some(flag) = stays.get_mut(index) {
                *flag = true;
            }
        }
    }
    let mut disjoint: Vec<Eligible<'a>> = Vec::new();
    for (eligible, stays) in eligible.into_iter().zip(stays) {
        if stays {
            disjoint.push(eligible);
        } else {
            omitted.push(omission(
                eligible.entry,
                vec![OmissionReason::OverlapsSelectedEntry],
            ));
        }
    }
    disjoint
}

fn fill<'a>(
    disjoint: Vec<Eligible<'a>>,
    plan_ceiling: WorkCharge,
    mut rule_ceilings: BTreeMap<&str, WorkCharge>,
    batch: &WorkCharge,
    omitted: &mut Vec<Omission>,
) -> Vec<Eligible<'a>> {
    let mut remaining: WorkCharge = plan_ceiling;
    let mut included: Vec<Eligible<'a>> = Vec::new();
    for eligible in disjoint {
        let charge: WorkCharge = eligible.charge;
        let reason: Option<OmissionReason> = if charge.fits_in(batch) {
            let rule_left: Option<Option<WorkCharge>> = eligible
                .rule_id()
                .and_then(|id| rule_ceilings.get(id))
                .map(|left| left.checked_sub(charge));
            match (remaining.checked_sub(charge), rule_left) {
                (Some(left), None) => {
                    remaining = left;
                    None
                }
                (Some(left), Some(Some(rule_left))) => {
                    remaining = left;
                    if let Some(id) = eligible.rule_id()
                        && let Some(slot) = rule_ceilings.get_mut(id)
                    {
                        *slot = rule_left;
                    }
                    None
                }
                (None, _) | (_, Some(None)) => Some(OmissionReason::ExceedsPlanLimit),
            }
        } else {
            Some(OmissionReason::ExceedsBatchLimit)
        };
        match reason {
            None => included.push(eligible),
            Some(reason) => omitted.push(omission(eligible.entry, vec![reason])),
        }
    }
    included
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BatchError {
    #[error("the charge of a target is larger than the batch ceiling")]
    ExceedsBatch,
    #[error("the steps and the charges of the plan do not agree")]
    Content,
}

impl BatchError {
    pub const fn family(&self) -> ErrorFamily {
        match self {
            Self::ExceedsBatch => ErrorFamily::Limits,
            Self::Content => ErrorFamily::Request,
        }
    }
}

pub fn split_batches(plan: &PlanContent, batch: &WorkCharge) -> Result<Vec<PlanBatch>, BatchError> {
    let has_application: bool = plan
        .targets
        .iter()
        .any(|target| !matches!(target.binding, TargetBinding::File(_)));
    if has_application {
        return Ok(Vec::new());
    }
    let mut batches: Vec<PlanBatch> = Vec::new();
    let mut current: Option<PlanBatch> = None;
    for step in &plan.steps {
        let target: &PlanTarget = plan.target(&step.target_id).ok_or(BatchError::Content)?;
        let charge: WorkCharge = match &target.binding {
            TargetBinding::File(file) => file.charge,
            TargetBinding::OwnerOperation(owner) => owner.charge,
            TargetBinding::Application(_) | TargetBinding::Process(_) => {
                return Err(BatchError::Content);
            }
        };
        if !charge.fits_in(batch) {
            return Err(BatchError::ExceedsBatch);
        }
        let extended: Option<WorkCharge> = match &current {
            Some(open) => open
                .charge
                .checked_add(charge)
                .filter(|sum| sum.fits_in(batch)),
            None => None,
        };
        if let (Some(open), Some(sum)) = (current.as_mut(), extended) {
            open.steps.push(step.step_id.clone());
            open.charge = sum;
        } else {
            batches.extend(current.take());
            current = Some(PlanBatch {
                steps: vec![step.step_id.clone()],
                charge,
            });
        }
    }
    batches.extend(current);
    Ok(batches)
}
