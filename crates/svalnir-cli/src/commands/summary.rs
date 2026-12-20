//! `clean inspect --all`: the inspection summary of each rule of the
//! registry (`docs/CLEANUP_RULES.md` section 13, "Inspection summary").
//!
//! It writes only the rule totals into a catalog store that exists, needs
//! no state directory, makes no plan, and removes nothing.

use serde::Serialize;
use svalnir_agent::client::cleanup::MiseRequest;
use svalnir_agent::client::cleanup::summary::rule_totals;
use svalnir_agent::client::cleanup::summary::{
    self, InspectionStatus, InspectionSummary, RootSummary, RuleRecord, SummaryInputs,
};
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::{DiscoveryHost, ReviewedRules, SharedEnvironment};
use svalnir_agent::scan::CancellationToken;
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
    growth_record: GrowthRecord,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum GrowthRecord {
    Recorded,
    NotDue,
    NoCatalogStore,
    Failed,
}

impl GrowthRecord {
    const fn label(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::NotDue => "not due yet",
            Self::NoCatalogStore => "not recorded (no catalog store)",
            Self::Failed => "failed to record rule totals",
        }
    }
}

fn record_totals(
    environment: &Environment,
    records: &[RuleRecord],
    config: &ValidatedConfig,
) -> GrowthRecord {
    let Ok(path) = environment.catalog_path() else {
        return GrowthRecord::Failed;
    };
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return GrowthRecord::NoCatalogStore;
        }
        Ok(metadata) if metadata.is_file() => {}
        _ => return GrowthRecord::Failed,
    }
    let Ok(state) = environment.state_directory() else {
        return GrowthRecord::Failed;
    };
    let Ok((options, _)) = svalnir_agent::client::storage::effective_catalog_limits(&state) else {
        return GrowthRecord::Failed;
    };
    let Ok(mut store) = svalnir_agent::store::Store::open(&path, &options) else {
        return GrowthRecord::Failed;
    };
    let Some(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
    else {
        return GrowthRecord::Failed;
    };
    match store.record_rule_totals(
        now,
        svalnir_agent::store::InspectionSource::Manual,
        &rule_totals(records, config),
    ) {
        Ok(true) => GrowthRecord::Recorded,
        Ok(false) => GrowthRecord::NotDue,
        Err(_) => GrowthRecord::Failed,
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
        put_line!(out, "Growth history: {}", self.growth_record.label());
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
        growth_record: record_totals(environment, &records, &context.config),
    };
    invocation.emit(Kind::Report, &view, SummaryView::render)?;
    Ok(ExitStatus::Success)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use crate::intervention_tests::{World, json, run};
    use crate::output::ExitStatus;
    use svalnir_agent::store::{Store, StoreOptions};

    const INSPECT: &[&str] = &["clean", "inspect", "--all"];

    fn check_history(world: &World, code: &str, message: &str) {
        let machine = json(&world.environment, INSPECT);
        assert_eq!(machine.status, ExitStatus::Success, "{}", machine.stdout);
        let result = machine.result();
        assert_eq!(result["growth_record"], code);
        assert!(
            result["rows"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty()),
            "{result}"
        );
        let text = run(&world.environment, INSPECT);
        assert_eq!(text.status, ExitStatus::Success, "{}", text.stdout);
        assert!(
            text.stdout.contains(&format!("Growth history: {message}")),
            "{}",
            text.stdout
        );
    }

    #[test]
    fn inspect_all_distinguishes_a_missing_catalog_from_an_open_failure() {
        let world = World::new();
        let path = world.environment.catalog_path().unwrap();
        check_history(
            &world,
            "no_catalog_store",
            "not recorded (no catalog store)",
        );
        assert!(!path.exists());
        world.environment.create_state_directory().unwrap();
        std::fs::write(&path, b"not a SQLite catalog").unwrap();
        check_history(&world, "failed", "failed to record rule totals");
        assert_eq!(std::fs::read(path).unwrap(), b"not a SQLite catalog");
    }

    #[test]
    fn inspect_all_reports_a_record_and_the_manual_interval() {
        let world = World::new();
        world.environment.create_state_directory().unwrap();
        let path = world.environment.catalog_path().unwrap();
        drop(Store::open(&path, &StoreOptions::default()).unwrap());
        let first = run(&world.environment, INSPECT);
        assert_eq!(first.status, ExitStatus::Success, "{}", first.stdout);
        assert!(
            first.stdout.contains("Growth history: recorded"),
            "{}",
            first.stdout
        );
        check_history(&world, "not_due", "not due yet");
    }
}
