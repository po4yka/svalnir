//! `clean explain PATH`: which rule claims a path and why
//! (`docs/CLEANUP_RULES.md` section 13, "Explanation of a path").
//!
//! The command is read-only, as `clean inspect --all`, whose inspection it
//! runs. Its output has no process argument: a reason is a stable name.

use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_agent::client::cleanup::explain::{
    self, Claim, ClaimRelation, PathExplanation, ProtectionRelation, ProtectionScope,
};
use svalnir_agent::client::cleanup::summary::{ReclaimBasis, RuleRecord};
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::ReviewedRules;
use svalnir_agent::scan::CancellationToken;
use svalnir_core::config::ValidatedConfig;
use svalnir_core::file::LosslessPath;

use super::summary::SummaryContext;
use super::{CommandFailure, Invocation};
use crate::cli::CleanExplainArgs;
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

const NOTE: &str = "An explanation gives no candidate and no authority, and removes nothing. A predicate of a unit of an inspection that the inspection does not examine is `unknown`; admission and the check before each step examine each predicate again.";

#[derive(Debug, Clone, Serialize)]
struct ExplainView {
    #[serde(flatten)]
    explanation: PathExplanation,
    note: &'static str,
}

fn render_claim(out: &mut String, claim: &Claim) {
    let relation: &str = match claim.relation {
        ClaimRelation::Unit => "the path is the unit",
        ClaimRelation::InsideUnit => "the path is in the unit",
    };
    put_line!(
        out,
        "Claimed by: {} (revision {}, {}, {}), layout {}",
        claim.rule,
        claim.revision,
        claim.kind.as_str(),
        claim.lifecycle,
        claim.layout.as_deref().unwrap_or("(not known)")
    );
    put_line!(out, "  Unit: {}   {relation}", claim.unit.display_label());
    if let Some(reclaim) = claim.reclaim {
        put_line!(
            out,
            "  Reclaim estimate: {}{}",
            human_bytes(reclaim.bytes.get()),
            match reclaim.basis {
                ReclaimBasis::PrivateAllocated => " (private allocated)",
                ReclaimBasis::AllocatedUpperBound => " (allocated, an upper estimate)",
            }
        );
    }
    out.push_str("  Predicates:\n");
    for predicate in &claim.predicates {
        put_line!(
            out,
            "    {:>2} {}: {} ({})",
            predicate.number,
            label(&predicate.predicate),
            predicate.result.as_str(),
            predicate.reason
        );
    }
    if !claim.other_reasons.is_empty() {
        put_line!(out, "  Other reasons: {}", claim.other_reasons.join(", "));
    }
    let modes: Vec<String> = claim
        .modes
        .iter()
        .map(|mode| {
            format!(
                "{} {}",
                mode.mode.as_str(),
                if mode.permitted {
                    "(permitted)"
                } else {
                    "(not permitted now)"
                }
            )
        })
        .collect();
    put_line!(out, "  Modes: {}", modes.join(", "));
}

fn label<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl ExplainView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        let explanation: &PathExplanation = &self.explanation;
        put_line!(out, "Path: {}", explanation.path.display_label());
        if explanation.claims.is_empty() {
            out.push_str("No rule claims this path.\n");
            if explanation.units_below > 0 {
                put_line!(
                    out,
                    "  {} units of the inspection are below it.",
                    explanation.units_below
                );
            }
        }
        for claim in &explanation.claims {
            render_claim(&mut out, claim);
        }
        put_line!(
            out,
            "Protection: catalog {}",
            explanation.protection.catalog
        );
        for protection in &explanation.protection.configuration {
            put_line!(
                out,
                "  {}   {}   {}",
                protection.path,
                match protection.scope {
                    ProtectionScope::ManualAndAutomatic => "[protections], manual and automatic",
                    ProtectionScope::Automatic => "[disk_guard.exclusions], automatic",
                },
                match protection.relation {
                    ProtectionRelation::Covers => "covers the path",
                    ProtectionRelation::ContainsProtected => "is below the path",
                }
            );
        }
        if !explanation.rules_not_inspected.is_empty() {
            put_line!(
                out,
                "Not inspected (failed): {}",
                explanation.rules_not_inspected.join(", ")
            );
        }
        put_line!(out, "{}", self.note);
        out
    }
}

fn path_not_found(path: &Path) -> ErrorBody {
    ErrorBody::new(
        "path_not_found",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        format!(
            "the path `{}` does not exist or cannot be resolved; the command made no change",
            path.display()
        ),
    )
    .with_fields(&["path"])
}

/// `clean explain PATH`.
pub(crate) fn explain_path(
    arguments: &CleanExplainArgs,
    registry: ReviewedRules,
    config: ValidatedConfig,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let absolute: PathBuf = environment.resolve(&arguments.path, &["path"])?;
    let resolved: PathBuf =
        explain::resolved(&absolute).ok_or_else(|| path_not_found(&arguments.path))?;
    let given: LosslessPath =
        LosslessPath::from_path(&resolved).map_err(|_| path_not_found(&arguments.path))?;
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let context: SummaryContext = SummaryContext::new(environment, registry, config);
    let records: Vec<RuleRecord> = context.records(environment, &CancellationToken::new())?;
    let view: ExplainView = ExplainView {
        explanation: explain::explain(given, &records, &locations, &context.config),
        note: NOTE,
    };
    invocation.emit(Kind::Report, &view, ExplainView::render)?;
    Ok(ExitStatus::Success)
}
