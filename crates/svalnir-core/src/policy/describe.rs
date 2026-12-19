use serde::Serialize;

use super::control::PolicyId;
use super::evidence::nanoseconds;
use crate::config::{
    AppBudget, DiskGuard, EvictionSchedule, MemoryGuard, Profile, ValidatedConfig,
};
use crate::quantity::{Bytes, EntryCount, Nanoseconds};

pub const DESCRIPTION_NOTE: &str = "These values are a validated configuration. They are not an \
     effective revision: the rule registry, the volume selectors, the application identities, \
     and the action grants are not checked here.";

const fn action_classes(policy: PolicyId) -> &'static [&'static str] {
    match policy {
        PolicyId::DiskGuard => &["EvictRegenerableData"],
        PolicyId::MemoryGuard => &["RequestApplicationExit", "ForceApplicationExit"],
    }
}

const fn enabled(config: &ValidatedConfig, policy: PolicyId) -> bool {
    match policy {
        PolicyId::DiskGuard => config.disk_guard().enabled,
        PolicyId::MemoryGuard => config.memory_guard().enabled,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyListEntry {
    pub policy: PolicyId,
    pub enabled: bool,
    pub profile: &'static str,
    pub intervention_requested: bool,
    pub action_classes: &'static [&'static str],
    pub trigger_count: usize,
}

fn list_entry(config: &ValidatedConfig, policy: PolicyId) -> PolicyListEntry {
    let enabled: bool = enabled(config, policy);
    PolicyListEntry {
        policy,
        enabled,
        profile: config.agent().profile.as_str(),
        intervention_requested: enabled && config.agent().profile != Profile::Observe,
        action_classes: action_classes(policy),
        trigger_count: match policy {
            PolicyId::DiskGuard => config
                .disk_guard()
                .volumes
                .len()
                .saturating_add(usize::from(config.disk_guard().schedule.is_some())),
            PolicyId::MemoryGuard => config.memory_guard().app_budgets.len().saturating_add(1),
        },
    }
}

pub fn list_policies(config: &ValidatedConfig) -> Vec<PolicyListEntry> {
    PolicyId::ALL
        .iter()
        .map(|policy| list_entry(config, *policy))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AgentTimingView {
    pub sample_interval: Nanoseconds,
    pub pressure_sample_interval: Nanoseconds,
    pub decision_sample_max_age: Nanoseconds,
    pub max_qualifying_sample_gap: Nanoseconds,
    pub plan_ttl: Nanoseconds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtectionsView {
    pub excluded_paths: Vec<String>,
    pub protected_bundle_ids: Vec<String>,
    pub protected_executable_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one key of the configuration schema"
)]
pub struct DiskGuardView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<EvictionSchedule>,
    pub volumes: Vec<String>,
    pub warn_below: Bytes,
    pub reclaim_below: Bytes,
    pub emergency_below: Bytes,
    pub recover_above: Bytes,
    pub sustain_for: Nanoseconds,
    pub emergency_sustain_for: Nanoseconds,
    pub recovery_stable_for: Nanoseconds,
    pub batch_limit: Bytes,
    pub pass_limit: Bytes,
    pub incident_limit: Bytes,
    pub batch_item_limit: EntryCount,
    pub pass_item_limit: EntryCount,
    pub incident_item_limit: EntryCount,
    pub pass_time_limit: Nanoseconds,
    pub max_passes_per_incident: u32,
    pub pass_cooldown: Nanoseconds,
    pub observe_after_action: Nanoseconds,
    pub no_effect_backoff: Nanoseconds,
    pub automatic_mode: &'static str,
    pub approved_rules: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub protect_archives: bool,
    pub protect_backups: bool,
    pub protect_databases: bool,
    pub protect_model_weights: bool,
}

impl DiskGuardView {
    fn of(guard: &DiskGuard) -> Self {
        Self {
            schedule: guard.schedule.clone(),
            volumes: guard.volumes.iter().map(ToString::to_string).collect(),
            warn_below: guard.warn_below,
            reclaim_below: guard.reclaim_below,
            emergency_below: guard.emergency_below,
            recover_above: guard.recover_above,
            sustain_for: nanoseconds(guard.sustain_for),
            emergency_sustain_for: nanoseconds(guard.emergency_sustain_for),
            recovery_stable_for: nanoseconds(guard.recovery_stable_for),
            batch_limit: guard.batch_limit,
            pass_limit: guard.pass_limit,
            incident_limit: guard.incident_limit,
            batch_item_limit: guard.batch_item_limit,
            pass_item_limit: guard.pass_item_limit,
            incident_item_limit: guard.incident_item_limit,
            pass_time_limit: nanoseconds(guard.pass_time_limit),
            max_passes_per_incident: guard.max_passes_per_incident.get(),
            pass_cooldown: nanoseconds(guard.pass_cooldown),
            observe_after_action: nanoseconds(guard.observe_after_action),
            no_effect_backoff: nanoseconds(guard.no_effect_backoff),
            automatic_mode: guard.automatic_mode.as_str(),
            approved_rules: guard
                .approved_rules
                .iter()
                .map(ToString::to_string)
                .collect(),
            excluded_paths: guard
                .exclusions
                .paths
                .iter()
                .map(ToString::to_string)
                .collect(),
            protect_archives: guard.exclusions.protect_archives,
            protect_backups: guard.exclusions.protect_backups,
            protect_databases: guard.exclusions.protect_databases,
            protect_model_weights: guard.exclusions.protect_model_weights,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppBudgetView {
    pub id: String,
    pub bundle_id: String,
    pub footprint_soft: Bytes,
    pub footprint_stop: Bytes,
    pub footprint_recover: Bytes,
    pub over_limit_for: Nanoseconds,
    pub cooldown: Nanoseconds,
    pub restart: &'static str,
}

impl AppBudgetView {
    fn of(budget: &AppBudget) -> Self {
        Self {
            id: budget.id.to_string(),
            bundle_id: budget.bundle_id.to_string(),
            footprint_soft: budget.footprint_soft,
            footprint_stop: budget.footprint_stop,
            footprint_recover: budget.footprint_recover,
            over_limit_for: nanoseconds(budget.over_limit_for),
            cooldown: nanoseconds(budget.cooldown),
            restart: budget.restart.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryGuardView {
    pub global_trigger: &'static str,
    pub sustain_for: Nanoseconds,
    pub grace_period: Nanoseconds,
    pub observe_after_action: Nanoseconds,
    pub recovery_stable_for: Nanoseconds,
    pub max_applications_per_incident: u32,
    pub protect_foreground: bool,
    pub allow_force_quit: bool,
    pub allow_volatile_journal_on_critical: bool,
    pub eligible_groups: Vec<&'static str>,
    pub protected_bundle_ids: Vec<String>,
    pub protected_executable_paths: Vec<String>,
    pub app_budgets: Vec<AppBudgetView>,
}

impl MemoryGuardView {
    fn of(guard: &MemoryGuard) -> Self {
        Self {
            global_trigger: guard.global_trigger.as_str(),
            sustain_for: nanoseconds(guard.sustain_for),
            grace_period: nanoseconds(guard.grace_period),
            observe_after_action: nanoseconds(guard.observe_after_action),
            recovery_stable_for: nanoseconds(guard.recovery_stable_for),
            max_applications_per_incident: guard.max_applications_per_incident.get(),
            protect_foreground: guard.protect_foreground,
            allow_force_quit: guard.allow_force_quit,
            allow_volatile_journal_on_critical: guard.allow_volatile_journal_on_critical,
            eligible_groups: guard
                .eligible_groups
                .iter()
                .map(|group| group.as_str())
                .collect(),
            protected_bundle_ids: guard
                .protected_bundle_ids
                .iter()
                .map(ToString::to_string)
                .collect(),
            protected_executable_paths: guard
                .protected_executable_paths
                .iter()
                .map(ToString::to_string)
                .collect(),
            app_budgets: guard.app_budgets.iter().map(AppBudgetView::of).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PolicySettings {
    DiskGuard(Box<DiskGuardView>),
    MemoryGuard(Box<MemoryGuardView>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDescription {
    pub policy: PolicyId,
    pub enabled: bool,
    pub profile: &'static str,
    pub intervention_requested: bool,
    pub action_classes: &'static [&'static str],
    pub schema_version: u32,
    pub template_revision: u32,
    pub agent: AgentTimingView,
    pub protections: ProtectionsView,
    pub settings: PolicySettings,
    pub explicit_keys: Vec<String>,
    pub note: &'static str,
}

pub fn show_policy(config: &ValidatedConfig, policy: PolicyId) -> PolicyDescription {
    let entry: PolicyListEntry = list_entry(config, policy);
    let agent = config.agent();
    let protections = config.protections();
    let table: &str = match policy {
        PolicyId::DiskGuard => "disk_guard.",
        PolicyId::MemoryGuard => "memory_guard.",
    };
    PolicyDescription {
        policy,
        enabled: entry.enabled,
        profile: entry.profile,
        intervention_requested: entry.intervention_requested,
        action_classes: entry.action_classes,
        schema_version: config.schema_version(),
        template_revision: config.template_revision(),
        agent: AgentTimingView {
            sample_interval: nanoseconds(agent.sample_interval),
            pressure_sample_interval: nanoseconds(agent.pressure_sample_interval),
            decision_sample_max_age: nanoseconds(agent.decision_sample_max_age),
            max_qualifying_sample_gap: nanoseconds(agent.max_qualifying_sample_gap),
            plan_ttl: nanoseconds(agent.plan_ttl),
        },
        protections: ProtectionsView {
            excluded_paths: protections
                .excluded_paths
                .iter()
                .map(ToString::to_string)
                .collect(),
            protected_bundle_ids: protections
                .protected_bundle_ids
                .iter()
                .map(ToString::to_string)
                .collect(),
            protected_executable_paths: protections
                .protected_executable_paths
                .iter()
                .map(ToString::to_string)
                .collect(),
        },
        settings: match policy {
            PolicyId::DiskGuard => {
                PolicySettings::DiskGuard(Box::new(DiskGuardView::of(config.disk_guard())))
            }
            PolicyId::MemoryGuard => {
                PolicySettings::MemoryGuard(Box::new(MemoryGuardView::of(config.memory_guard())))
            }
        },
        explicit_keys: config
            .explicit_keys()
            .filter(|key| {
                key.starts_with(table)
                    || key.starts_with("agent.")
                    || key.starts_with("protections.")
            })
            .map(str::to_owned)
            .collect(),
        note: DESCRIPTION_NOTE,
    }
}
