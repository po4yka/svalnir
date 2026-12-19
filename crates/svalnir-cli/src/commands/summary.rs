//! `clean inspect --all`: the inspection summary of each rule of the
//! registry (`docs/CLEANUP_RULES.md` section 13, "Inspection summary").
//!
//! It writes only the rule totals into a catalog store that exists, needs
//! no state directory, makes no plan, and removes nothing.

use serde::Serialize;
use svalnir_agent::client::cleanup::MiseRequest;
use svalnir_agent::client::cleanup::summary::{
    self, InspectionStatus, InspectionSummary, RootSummary, RuleRecord, SummaryInputs,
};
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::{DiscoveryHost, ReviewedRules, SharedEnvironment};
use svalnir_agent::scan::CancellationToken;
use svalnir_agent::store::{MAX_RULE_TOTALS, RuleTotal};
use svalnir_core::config::ValidatedConfig;

use super::{CommandFailure, Invocation, session};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

const NOTE: &str = "The summary gives no candidate and no authority, and removes nothing. Each sum is an estimate, not a promise of a capacity change; the shared bytes are not a reclaim figure.";

/// The result of `clean inspect --all`.
#[derive(Debug, Clone, Serialize)]
struct SummaryView {
    all: bool,
    #[serde(flatten)]
    summary: InspectionSummary,
    note: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    growth_record: Option<&'static str>,
}

fn rule_totals(records: &[RuleRecord]) -> Vec<RuleTotal> {
    records
        .iter()
        .take(MAX_RULE_TOTALS)
        .map(|record| RuleTotal {
            rule_id: record.rule.reference.id.as_str().to_owned(),
            unit_bytes: record
                .units
                .iter()
                .filter_map(|unit| unit.reclaim.as_ref())
                .fold(0_u64, |sum, reclaim| {
                    sum.saturating_add(reclaim.bytes.get())
                }),
            units: u64::try_from(record.units.len()).unwrap_or(u64::MAX),
            complete: record.complete,
        })
        .collect()
}

fn record_totals(environment: &Environment, records: &[RuleRecord]) -> &'static str {
    let Ok(path) = environment.catalog_path() else {
        return "no_catalog_store";
    };
    if !path.is_file() {
        return "no_catalog_store";
    }
    let Ok(state) = environment.state_directory() else {
        return "failed";
    };
    let Ok((options, _)) = svalnir_agent::client::storage::effective_catalog_limits(&state) else {
        return "failed";
    };
    let Ok(mut store) = svalnir_agent::store::Store::open(&path, &options) else {
        return "no_catalog_store";
    };
    let Some(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
    else {
        return "failed";
    };
    match store.record_rule_totals(now, &rule_totals(records)) {
        Ok(true) => "recorded",
        Ok(false) => "not_due",
        Err(_) => "failed",
    }
}

fn status_label(status: &InspectionStatus) -> String {
    match status {
        InspectionStatus::Inspected => "inspected".to_owned(),
        InspectionStatus::Failed { error } => format!("failed: {}", error.code),
        InspectionStatus::NotAvailable => "not available".to_owned(),
    }
}

impl SummaryView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        put_line!(out, "Inspection summary of each rule (sums are estimates)");
        for row in &self.summary.rows {
            let root: String = match &row.root {
                RootSummary::Resolved { paths } => paths
                    .iter()
                    .map(svalnir_core::file::LosslessPath::display_label)
                    .collect::<Vec<String>>()
                    .join(", "),
                RootSummary::None { reason } => format!("no root: {reason}"),
            };
            put_line!(
                out,
                "  {}   {}   {}   {}   {}",
                row.rule,
                row.kind.as_str(),
                row.lifecycle,
                row.mode_class.as_str(),
                status_label(&row.status)
            );
            put_line!(
                out,
                "    Root: {root}   Units: {} ({} eligible)   Estimate: {}{}{}{}",
                row.units,
                row.eligible_units,
                human_bytes(row.reclaim_estimate_bytes),
                if row.upper_bound_units > 0 {
                    format!(", {} as an upper estimate", row.upper_bound_units)
                } else {
                    String::new()
                },
                if row.shared_bytes > 0 {
                    format!(
                        ", {} shared (not a reclaim figure)",
                        human_bytes(row.shared_bytes)
                    )
                } else {
                    String::new()
                },
                if row.complete { "" } else { ", not complete" }
            );
        }
        put_line!(out, "By mode class (estimates)");
        for total in &self.summary.totals {
            put_line!(
                out,
                "  {}   {} rules   {} units   estimate {}{}",
                total.mode_class.as_str(),
                total.rules,
                total.units,
                human_bytes(total.reclaim_estimate_bytes),
                if total.shared_bytes > 0 {
                    format!(
                        ", {} shared (not a reclaim figure)",
                        human_bytes(total.shared_bytes)
                    )
                } else {
                    String::new()
                }
            );
        }
        put_line!(out, "{}", self.note);
        out
    }
}

/// The inputs of a summary of this client: the configuration proposal, the
/// protected locations of the home directory and of the state directory,
/// and the process evidence of the seams.
pub(crate) struct SummaryContext {
    pub(crate) registry: ReviewedRules,
    pub(crate) config: ValidatedConfig,
    pub(crate) host: DiscoveryHost,
    pub(crate) evidence: SharedEnvironment,
}

impl SummaryContext {
    /// The context of `environment`.
    pub(crate) fn new(
        environment: &Environment,
        registry: ReviewedRules,
        config: ValidatedConfig,
    ) -> Self {
        let locations: ProtectedLocations = ProtectedLocations::resolve(
            environment.home.as_deref(),
            environment.state_directory().ok().as_deref(),
        );
        let mut host: DiscoveryHost =
            DiscoveryHost::automatic(session::current_uid(), locations, &config);
        host.full_disk_access = environment.seams.full_disk_access();
        Self {
            registry,
            config,
            host,
            evidence: environment.seams.discovery_environment(),
        }
    }

    /// The inspection of each rule.
    pub(crate) fn records(
        &self,
        environment: &Environment,
        cancel: &CancellationToken,
    ) -> Result<Vec<RuleRecord>, ErrorBody> {
        let inputs: SummaryInputs<'_> = SummaryInputs {
            registry: &self.registry,
            config: &self.config,
            host: &self.host,
            environment: self.evidence.as_ref(),
            mise: MiseRequest {
                read: true,
                state_home: environment.xdg_state_home.as_deref(),
                config_home: environment.xdg_config_home.as_deref(),
            },
        };
        summary::inspect_each_rule(&inputs, cancel).map_err(|_| {
            ErrorBody::new(
                "inspection_cancelled",
                ErrorFamily::Native,
                ErrorStage::Dispatch,
                "the inspection was cancelled and has no result; the command made no change",
            )
        })
    }
}

/// `clean inspect --all`.
pub(crate) fn inspect_all(
    registry: ReviewedRules,
    config: ValidatedConfig,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let context: SummaryContext = SummaryContext::new(environment, registry, config);
    let records: Vec<RuleRecord> = context.records(environment, &CancellationToken::new())?;
    let view: SummaryView = SummaryView {
        all: true,
        summary: summary::summarize(&records),
        note: NOTE,
        growth_record: Some(record_totals(environment, &records)),
    };
    invocation.emit(Kind::Report, &view, SummaryView::render)?;
    Ok(ExitStatus::Success)
}
