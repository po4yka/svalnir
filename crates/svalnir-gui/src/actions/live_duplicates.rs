use super::{
    ActionState, Unavailable,
    cleanup::{CleanupProposal, CleanupRequest, TRASH_STATEMENT},
    live_cleanup::{PlanInputs, plan_refusal, proposal_of},
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use svalnir_agent::{
    client::cleanup::{
        ManualPlanError, ManualPlanInputs,
        duplicates::{
            DuplicateEntries, DuplicateSelectionError, DuplicateSelectionInputs, result_root,
            select_duplicates,
        },
        trash,
    },
    duplicates::store::{self, StoreError},
};
use svalnir_core::{
    duplicate::DuplicateResult,
    file::LosslessPath,
    id::{DuplicateResultId, PlanId},
    plan::{DuplicateSelection, PlanExplanation, PlanOutcome, explain},
};

fn saved_result(
    state_directory: Option<&Path>,
    result_id: &str,
) -> Result<DuplicateResult, ActionState> {
    let directory: &Path =
        state_directory.ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
    let id: DuplicateResultId = DuplicateResultId::new(result_id.to_owned())
        .map_err(|_| ActionState::refused("duplicate_result_not_found"))?;
    store::load(directory, &id).map_err(|error| {
        ActionState::refused(match error {
            StoreError::NotFound => "duplicate_result_not_found",
            _ => "duplicate_result_not_usable",
        })
    })
}

pub(super) fn build(
    request: &CleanupRequest,
    result_id: &str,
    entries: &[PathBuf],
    inputs: &PlanInputs<'_>,
    plan: &ManualPlanInputs<'_>,
) -> Result<CleanupProposal, ActionState> {
    if entries.is_empty() {
        return Err(ActionState::refused("entry_required"));
    }
    let result: DuplicateResult = saved_result(inputs.state_directory, result_id)?;
    let mut named: BTreeSet<LosslessPath> = BTreeSet::new();
    for entry in entries {
        let path: LosslessPath = LosslessPath::from_path(entry)
            .ok()
            .filter(|path| result.member(path).is_some())
            .ok_or_else(|| ActionState::refused("entry_not_in_result"))?;
        named.insert(path);
    }
    let root = result_root(&result).map_err(|error| {
        ActionState::refused(match error {
            trash::ScanRootError::RootWithoutComponent => "plan_not_buildable",
            trash::ScanRootError::Stale(_) => "duplicate_result_stale",
            trash::ScanRootError::VolumeIdentity => "volume_identity_unavailable",
            trash::ScanRootError::Identity => "identity_unavailable",
        })
    })?;
    let home: Option<PathBuf> = inputs
        .environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok());
    let state_directory: Option<PathBuf> = inputs
        .state_directory
        .and_then(|directory| std::fs::canonicalize(directory).ok());
    let chosen: DuplicateEntries = select_duplicates(
        &result,
        &DuplicateSelectionInputs {
            root: &root,
            plan_text: plan.plan_text,
            home: home.as_deref(),
            state_directory: state_directory.as_deref(),
            named: &named,
        },
    )
    .map_err(|error| {
        ActionState::refused(match error {
            DuplicateSelectionError::NotInResult(_) => "entry_not_in_result",
            DuplicateSelectionError::AllCopies(_) => "duplicate_selection_all_copies",
            DuplicateSelectionError::Identity => "identity_unavailable",
        })
    })?;
    let plan_id: PlanId =
        PlanId::new(plan.plan_text).map_err(|_| ActionState::refused("identity_unavailable"))?;
    let outcome: PlanOutcome = trash::build_duplicate_scan_plan(
        &trash::ScanPlanInputs {
            plan_id: &plan_id,
            principal: plan.principal,
            policy_revision: plan.policy_revision,
            config: plan.config,
            clock: plan.clock,
            created_wall: plan.created_wall,
            home: plan.home_directory,
            permanent: false,
            entries: &chosen.entries,
            preset: None,
        },
        &DuplicateSelection {
            result_id: &result.result_id,
            targets: &chosen.targets,
        },
    )
    .map_err(|error| plan_refusal(&ManualPlanError::Build(error)))?;
    if let Some(refusal) = trash::protection_refusal(&outcome) {
        return Err(ActionState::refused(refusal.code()));
    }
    let explanation: PlanExplanation = explain(&outcome, plan.clock);
    let mut proposal: CleanupProposal = proposal_of(request, &outcome, &explanation);
    proposal.permanent = false;
    proposal.estimate = None;
    TRASH_STATEMENT.clone_into(&mut proposal.estimate_statement);
    for target in &mut proposal.targets {
        if let Some(kept) = chosen
            .kept
            .iter()
            .find(|kept| kept.path.display_label() == target.path)
        {
            target.path = format!(
                "{}, kept copy: {}",
                target.path,
                kept.kept_path.display_label()
            );
        }
    }
    for stale in &chosen.stale {
        proposal.omitted_count += 1;
        if proposal.omitted.len() < super::cleanup::TARGET_LIMIT {
            proposal
                .omitted
                .push((stale.path.display_label(), stale.reason.to_owned()));
        }
    }
    Ok(proposal)
}
