use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::action::{ActionClass, Escalation};
use crate::config::{AppBudget, EvictionSchedule, Profile, ValidatedConfig};
use crate::id::RuleId;
use crate::policy::PolicyId;
use crate::quantity::{Bytes, Nanoseconds};
use crate::rule::{ApprovedRoot, Rule, RuleMode, RuleRef, RuleRegistry};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeError {
    #[error("the rule {rule} is not registered")]
    UnknownRule { rule: RuleId },
    #[error("the rule {rule} has more than one registered revision")]
    AmbiguousRule { rule: RuleId },
    #[error("the rule {} has no automatic eviction mode", rule.id)]
    NoAutomaticMode { rule: RuleRef },
    #[error("the value of {key} is out of range")]
    ValueOutOfRange { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub key: String,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThresholdUnit {
    Bytes,
    Nanoseconds,
    Count,
}

const THRESHOLD_FIELDS: [(&str, &str, ThresholdUnit); 34] = {
    use ThresholdUnit::{Bytes as B, Count as C, Nanoseconds as T};
    [
        ("agent", "sample_interval", T),
        ("agent", "pressure_sample_interval", T),
        ("agent", "decision_sample_max_age", T),
        ("agent", "max_qualifying_sample_gap", T),
        ("agent", "plan_ttl", T),
        ("agent", "manual_plan_ttl", T),
        ("disk_guard", "warn_below", B),
        ("disk_guard", "reclaim_below", B),
        ("disk_guard", "emergency_below", B),
        ("disk_guard", "recover_above", B),
        ("disk_guard", "sustain_for", T),
        ("disk_guard", "emergency_sustain_for", T),
        ("disk_guard", "recovery_stable_for", T),
        ("disk_guard", "batch_limit", B),
        ("disk_guard", "pass_limit", B),
        ("disk_guard", "incident_limit", B),
        ("disk_guard", "batch_item_limit", C),
        ("disk_guard", "pass_item_limit", C),
        ("disk_guard", "incident_item_limit", C),
        ("disk_guard", "pass_time_limit", T),
        ("disk_guard", "max_passes_per_incident", C),
        ("disk_guard", "pass_cooldown", T),
        ("disk_guard", "observe_after_action", T),
        ("disk_guard", "no_effect_backoff", T),
        ("memory_guard", "sustain_for", T),
        ("memory_guard", "grace_period", T),
        ("memory_guard", "observe_after_action", T),
        ("memory_guard", "recovery_stable_for", T),
        ("memory_guard", "max_applications_per_incident", C),
        ("memory_guard.app_budgets[]", "footprint_soft", B),
        ("memory_guard.app_budgets[]", "footprint_stop", B),
        ("memory_guard.app_budgets[]", "footprint_recover", B),
        ("memory_guard.app_budgets[]", "over_limit_for", T),
        ("memory_guard.app_budgets[]", "cooldown", T),
    ]
};

const BUDGET_PREFIX: &str = "memory_guard.app_budgets[";

pub fn threshold_unit(key: &str) -> Option<ThresholdUnit> {
    let (table, field): (&str, &str) = match key.strip_prefix(BUDGET_PREFIX) {
        Some(rest) => {
            let (_, field) = rest.rsplit_once("].")?;
            ("memory_guard.app_budgets[]", field)
        }
        None => key.split_once('.')?,
    };
    THRESHOLD_FIELDS
        .iter()
        .find(|(known_table, known_field, _)| *known_table == table && *known_field == field)
        .map(|(_, _, unit)| *unit)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "unit", content = "value", rename_all = "snake_case")]
pub enum ThresholdValue {
    Bytes(Bytes),
    Nanoseconds(Nanoseconds),
    Count(u64),
}

fn exact_text(value: u64, units: &[(u64, &str)]) -> String {
    for (factor, unit) in units {
        if value != 0 && value.is_multiple_of(*factor) {
            return format!("{}{unit}", value / factor);
        }
    }
    let unit: &str = units.last().map_or("", |(_, unit)| unit);
    format!("{value}{unit}")
}

impl std::fmt::Display for ThresholdValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const KIB: u64 = 1024;
        const MILLISECOND: u64 = 1_000_000;
        const SECOND: u64 = 1000 * MILLISECOND;
        let text: String = match self {
            Self::Bytes(size) => exact_text(
                size.get(),
                &[
                    (KIB * KIB * KIB * KIB, "TiB"),
                    (KIB * KIB * KIB, "GiB"),
                    (KIB * KIB, "MiB"),
                    (KIB, "KiB"),
                    (1, "B"),
                ],
            ),
            Self::Nanoseconds(time) if time.get() == 0 => "0s".to_owned(),
            Self::Nanoseconds(time) => exact_text(
                time.get(),
                &[
                    (86_400 * SECOND, "d"),
                    (3600 * SECOND, "h"),
                    (60 * SECOND, "m"),
                    (SECOND, "s"),
                    (MILLISECOND, "ms"),
                    (1, "ns"),
                ],
            ),
            Self::Count(count) => count.to_string(),
        };
        formatter.write_str(&text)
    }
}

impl Threshold {
    pub fn unit(&self) -> Option<ThresholdUnit> {
        threshold_unit(&self.key)
    }

    pub fn typed_value(&self) -> Option<ThresholdValue> {
        self.unit().map(|unit| match unit {
            ThresholdUnit::Bytes => ThresholdValue::Bytes(Bytes::new(self.value)),
            ThresholdUnit::Nanoseconds => ThresholdValue::Nanoseconds(Nanoseconds::new(self.value)),
            ThresholdUnit::Count => ThresholdValue::Count(self.value),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleScope {
    pub reference: RuleRef,
    pub roots: Vec<ApprovedRoot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskScope {
    pub schedule: Option<EvictionSchedule>,
    pub requested: bool,
    pub volumes: Vec<String>,
    pub rules: Vec<RuleScope>,
    pub excluded_paths: Vec<String>,
    pub thresholds: Vec<Threshold>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one key of the configuration schema"
)]
pub struct MemoryScope {
    pub requested: bool,
    pub allow_force_quit: bool,
    pub allow_volatile_journal_on_critical: bool,
    pub protect_foreground: bool,
    pub eligible_groups: Vec<String>,
    pub app_budgets: Vec<String>,
    pub protected_bundle_ids: Vec<String>,
    pub protected_executable_paths: Vec<String>,
    pub thresholds: Vec<Threshold>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyScope {
    pub profile: String,
    pub excluded_paths: Vec<String>,
    pub protected_bundle_ids: Vec<String>,
    pub protected_executable_paths: Vec<String>,
    pub agent_thresholds: Vec<Threshold>,
    pub fixed_settings: Vec<Setting>,
    pub disk: DiskScope,
    pub memory: MemoryScope,
}

fn sorted(mut texts: Vec<String>) -> Vec<String> {
    texts.sort();
    texts.dedup();
    texts
}

fn texts<T: ToString>(items: &[T]) -> Vec<String> {
    sorted(items.iter().map(ToString::to_string).collect())
}

fn time(key: &str, value: Duration) -> Result<Threshold, ScopeError> {
    let value: u64 = u64::try_from(value.as_nanos()).map_err(|_| ScopeError::ValueOutOfRange {
        key: key.to_owned(),
    })?;
    Ok(number(key, value))
}

fn number(key: &str, value: u64) -> Threshold {
    Threshold {
        key: key.to_owned(),
        value,
    }
}

fn by_key(mut thresholds: Vec<Threshold>) -> Vec<Threshold> {
    thresholds.sort_by(|left, right| left.key.cmp(&right.key));
    thresholds
}

fn rule_scopes(
    approved: &[RuleId],
    registry: &dyn RuleRegistry,
) -> Result<Vec<RuleScope>, ScopeError> {
    let registered: Vec<&Rule> = registry.rules();
    let mut scopes: Vec<RuleScope> = Vec::with_capacity(approved.len());
    for rule_id in approved {
        let mut revisions = registered
            .iter()
            .filter(|rule| &rule.reference.id == rule_id);
        let Some(rule) = revisions.next() else {
            return Err(ScopeError::UnknownRule {
                rule: rule_id.clone(),
            });
        };
        if revisions.next().is_some() {
            return Err(ScopeError::AmbiguousRule {
                rule: rule_id.clone(),
            });
        }
        if !rule.modes.contains(&RuleMode::AutomaticEviction) {
            return Err(ScopeError::NoAutomaticMode {
                rule: rule.reference.clone(),
            });
        }
        let mut roots: Vec<ApprovedRoot> = rule.roots.clone();
        roots.sort_by(|left, right| {
            (left.base.as_str(), &left.relative).cmp(&(right.base.as_str(), &right.relative))
        });
        if !scopes.iter().any(|scope| scope.reference == rule.reference) {
            scopes.push(RuleScope {
                reference: rule.reference.clone(),
                roots,
            });
        }
    }
    scopes.sort_by(|left, right| left.reference.cmp(&right.reference));
    Ok(scopes)
}

fn fixed_settings(config: &ValidatedConfig) -> Vec<Setting> {
    let disk = config.disk_guard();
    let memory = config.memory_guard();
    let setting = |key: &str, value: String| Setting {
        key: key.to_owned(),
        value,
    };
    let exclusions = &disk.exclusions;
    let mut settings: Vec<Setting> = vec![
        setting("disk_guard.automatic_mode", disk.automatic_mode.to_string()),
        setting(
            "disk_guard.exclusions.protect_archives",
            exclusions.protect_archives.to_string(),
        ),
        setting(
            "disk_guard.exclusions.protect_backups",
            exclusions.protect_backups.to_string(),
        ),
        setting(
            "disk_guard.exclusions.protect_databases",
            exclusions.protect_databases.to_string(),
        ),
        setting(
            "disk_guard.exclusions.protect_model_weights",
            exclusions.protect_model_weights.to_string(),
        ),
        setting(
            "memory_guard.global_trigger",
            memory.global_trigger.to_string(),
        ),
    ];
    for budget in &memory.app_budgets {
        settings.push(setting(
            &format!("memory_guard.app_budgets[{}].restart", budget.id),
            budget.restart.to_string(),
        ));
    }
    settings.sort_by(|left, right| left.key.cmp(&right.key));
    settings
}

fn budget_thresholds(budget: &AppBudget) -> Result<[Threshold; 5], ScopeError> {
    let key = |field: &str| format!("memory_guard.app_budgets[{}].{field}", budget.id);
    Ok([
        number(&key("footprint_soft"), budget.footprint_soft.get()),
        number(&key("footprint_stop"), budget.footprint_stop.get()),
        number(&key("footprint_recover"), budget.footprint_recover.get()),
        time(&key("over_limit_for"), budget.over_limit_for)?,
        time(&key("cooldown"), budget.cooldown)?,
    ])
}

impl DiskScope {
    fn of(config: &ValidatedConfig, registry: &dyn RuleRegistry) -> Result<Self, ScopeError> {
        let guard = config.disk_guard();
        let thresholds: Vec<Threshold> = vec![
            number("disk_guard.warn_below", guard.warn_below.get()),
            number("disk_guard.reclaim_below", guard.reclaim_below.get()),
            number("disk_guard.emergency_below", guard.emergency_below.get()),
            number("disk_guard.recover_above", guard.recover_above.get()),
            time("disk_guard.sustain_for", guard.sustain_for)?,
            time(
                "disk_guard.emergency_sustain_for",
                guard.emergency_sustain_for,
            )?,
            time("disk_guard.recovery_stable_for", guard.recovery_stable_for)?,
            number("disk_guard.batch_limit", guard.batch_limit.get()),
            number("disk_guard.pass_limit", guard.pass_limit.get()),
            number("disk_guard.incident_limit", guard.incident_limit.get()),
            number("disk_guard.batch_item_limit", guard.batch_item_limit.get()),
            number("disk_guard.pass_item_limit", guard.pass_item_limit.get()),
            number(
                "disk_guard.incident_item_limit",
                guard.incident_item_limit.get(),
            ),
            time("disk_guard.pass_time_limit", guard.pass_time_limit)?,
            number(
                "disk_guard.max_passes_per_incident",
                u64::from(guard.max_passes_per_incident.get()),
            ),
            time("disk_guard.pass_cooldown", guard.pass_cooldown)?,
            time(
                "disk_guard.observe_after_action",
                guard.observe_after_action,
            )?,
            time("disk_guard.no_effect_backoff", guard.no_effect_backoff)?,
        ];
        Ok(Self {
            schedule: guard.schedule.clone(),
            requested: guard.enabled,
            volumes: texts(&guard.volumes),
            rules: rule_scopes(&guard.approved_rules, registry)?,
            excluded_paths: texts(&guard.exclusions.paths),
            thresholds: by_key(thresholds),
        })
    }
}

impl MemoryScope {
    fn of(config: &ValidatedConfig) -> Result<Self, ScopeError> {
        let guard = config.memory_guard();
        let mut thresholds: Vec<Threshold> = vec![
            time("memory_guard.sustain_for", guard.sustain_for)?,
            time("memory_guard.grace_period", guard.grace_period)?,
            time(
                "memory_guard.observe_after_action",
                guard.observe_after_action,
            )?,
            time(
                "memory_guard.recovery_stable_for",
                guard.recovery_stable_for,
            )?,
            number(
                "memory_guard.max_applications_per_incident",
                u64::from(guard.max_applications_per_incident.get()),
            ),
        ];
        for budget in &guard.app_budgets {
            thresholds.extend(budget_thresholds(budget)?);
        }
        let app_budgets: Vec<String> = guard
            .app_budgets
            .iter()
            .map(|budget| format!("{}={}", budget.id, budget.bundle_id))
            .collect();
        Ok(Self {
            requested: guard.enabled,
            allow_force_quit: guard.allow_force_quit,
            allow_volatile_journal_on_critical: guard.allow_volatile_journal_on_critical,
            protect_foreground: guard.protect_foreground,
            eligible_groups: texts(&guard.eligible_groups),
            app_budgets: sorted(app_budgets),
            protected_bundle_ids: texts(&guard.protected_bundle_ids),
            protected_executable_paths: texts(&guard.protected_executable_paths),
            thresholds: by_key(thresholds),
        })
    }
}

impl PolicyScope {
    pub fn of(config: &ValidatedConfig, registry: &dyn RuleRegistry) -> Result<Self, ScopeError> {
        let agent = config.agent();
        let protections = config.protections();
        let agent_thresholds: Vec<Threshold> = vec![
            time("agent.sample_interval", agent.sample_interval)?,
            time(
                "agent.pressure_sample_interval",
                agent.pressure_sample_interval,
            )?,
            time(
                "agent.decision_sample_max_age",
                agent.decision_sample_max_age,
            )?,
            time(
                "agent.max_qualifying_sample_gap",
                agent.max_qualifying_sample_gap,
            )?,
            time("agent.plan_ttl", agent.plan_ttl)?,
            time("agent.manual_plan_ttl", agent.manual_plan_ttl)?,
        ];
        Ok(Self {
            profile: agent.profile.as_str().to_owned(),
            excluded_paths: texts(&protections.excluded_paths),
            protected_bundle_ids: texts(&protections.protected_bundle_ids),
            protected_executable_paths: texts(&protections.protected_executable_paths),
            agent_thresholds: by_key(agent_thresholds),
            fixed_settings: fixed_settings(config),
            disk: DiskScope::of(config, registry)?,
            memory: MemoryScope::of(config)?,
        })
    }

    pub(super) fn none() -> Self {
        Self {
            profile: Profile::Observe.as_str().to_owned(),
            excluded_paths: Vec::new(),
            protected_bundle_ids: Vec::new(),
            protected_executable_paths: Vec::new(),
            agent_thresholds: Vec::new(),
            fixed_settings: Vec::new(),
            disk: DiskScope {
                schedule: None,
                requested: false,
                volumes: Vec::new(),
                rules: Vec::new(),
                excluded_paths: Vec::new(),
                thresholds: Vec::new(),
            },
            memory: MemoryScope {
                requested: false,
                allow_force_quit: false,
                allow_volatile_journal_on_critical: false,
                protect_foreground: true,
                eligible_groups: Vec::new(),
                app_budgets: Vec::new(),
                protected_bundle_ids: Vec::new(),
                protected_executable_paths: Vec::new(),
                thresholds: Vec::new(),
            },
        }
    }

    pub fn profile_permits_intervention(&self) -> bool {
        Profile::from_text(&self.profile).is_some_and(|profile| profile != Profile::Observe)
    }

    pub const fn requests(&self, policy: PolicyId) -> bool {
        match policy {
            PolicyId::DiskGuard => self.disk.requested,
            PolicyId::MemoryGuard => self.memory.requested,
        }
    }

    pub fn action_classes(&self, policy: PolicyId) -> Vec<ActionClass> {
        match policy {
            PolicyId::DiskGuard if self.disk.requested => {
                vec![ActionClass::EvictRegenerableData]
            }
            PolicyId::MemoryGuard if self.memory.requested && self.memory.allow_force_quit => {
                vec![
                    ActionClass::RequestApplicationExit,
                    ActionClass::ForceApplicationExit,
                ]
            }
            PolicyId::MemoryGuard if self.memory.requested => {
                vec![ActionClass::RequestApplicationExit]
            }
            PolicyId::DiskGuard | PolicyId::MemoryGuard => Vec::new(),
        }
    }

    pub fn escalations(&self, policy: PolicyId) -> Vec<Escalation> {
        match policy {
            PolicyId::MemoryGuard if self.memory.requested && self.memory.allow_force_quit => {
                vec![Escalation::ForceAfterGrace]
            }
            PolicyId::DiskGuard | PolicyId::MemoryGuard => Vec::new(),
        }
    }

    pub fn rules(&self, policy: PolicyId) -> Vec<RuleRef> {
        match policy {
            PolicyId::DiskGuard => self
                .disk
                .rules
                .iter()
                .map(|rule| rule.reference.clone())
                .collect(),
            PolicyId::MemoryGuard => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeDifferenceKind {
    Profile,
    EligibleRoot,
    ApprovedRule,
    ActionClass,
    RecordingException,
    ProtectedTargetException,
    Threshold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeEffect {
    Narrowing,
    Neutral,
    Widening,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedGuards {
    DiskGuard,
    MemoryGuard,
    Both,
}

impl AffectedGuards {
    pub const fn includes(self, policy: PolicyId) -> bool {
        matches!(
            (self, policy),
            (Self::Both, _)
                | (Self::DiskGuard, PolicyId::DiskGuard)
                | (Self::MemoryGuard, PolicyId::MemoryGuard)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTable {
    Protections,
    DiskGuardExclusions,
    MemoryGuard,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "subject", rename_all = "snake_case")]
pub enum ScopeSubject {
    Profile,
    Volume {
        selector: String,
    },
    RuleRoot {
        rule: RuleRef,
        root: ApprovedRoot,
    },
    EligibleGroup {
        group: String,
    },
    AppBudget {
        budget: String,
    },
    ApprovedRule {
        rule: RuleRef,
    },
    ActionClass {
        class: ActionClass,
    },
    Escalation {
        escalation: Escalation,
    },
    VolatileJournalOnCritical,
    ExcludedPath {
        table: ProtectionTable,
        path: String,
    },
    ProtectedBundleId {
        table: ProtectionTable,
        bundle_id: String,
    },
    ProtectedExecutablePath {
        table: ProtectionTable,
        path: String,
    },
    ForegroundProtection,
    Threshold {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum ScopeChange {
    Added,
    Removed,
    Changed { from: String, to: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeDifference {
    pub kind: ScopeDifferenceKind,
    pub guards: AffectedGuards,
    pub subject: ScopeSubject,
    pub change: ScopeChange,
    pub effect: ScopeEffect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    LargerIsWider,
    SmallerIsWider,
    Neutral,
    Unordered,
}

fn direction(key: &str) -> Direction {
    let section: &str = key.split('.').next().unwrap_or(key);
    let field: &str = key.rsplit('.').next().unwrap_or(key);
    let is_budget: bool = key.starts_with("memory_guard.app_budgets[");
    match (section, field) {
        ("agent", "sample_interval" | "pressure_sample_interval" | "manual_plan_ttl")
        | ("disk_guard", "warn_below") => Direction::Neutral,
        ("agent", "decision_sample_max_age" | "max_qualifying_sample_gap" | "plan_ttl")
        | (
            "disk_guard",
            "reclaim_below"
            | "emergency_below"
            | "recover_above"
            | "batch_limit"
            | "pass_limit"
            | "incident_limit"
            | "batch_item_limit"
            | "pass_item_limit"
            | "incident_item_limit"
            | "pass_time_limit"
            | "max_passes_per_incident",
        ) => Direction::LargerIsWider,
        (
            "disk_guard",
            "sustain_for"
            | "emergency_sustain_for"
            | "pass_cooldown"
            | "observe_after_action"
            | "no_effect_backoff",
        ) => Direction::SmallerIsWider,
        ("memory_guard", "footprint_soft") if is_budget => Direction::Neutral,
        ("memory_guard", "footprint_stop" | "over_limit_for" | "cooldown") if is_budget => {
            Direction::SmallerIsWider
        }
        ("memory_guard", "sustain_for" | "grace_period" | "observe_after_action") if !is_budget => {
            Direction::SmallerIsWider
        }
        ("memory_guard", "max_applications_per_incident") if !is_budget => Direction::LargerIsWider,
        _ => Direction::Unordered,
    }
}

fn guards_of(key: &str) -> AffectedGuards {
    match key.split('.').next() {
        Some("disk_guard") => AffectedGuards::DiskGuard,
        Some("memory_guard") => AffectedGuards::MemoryGuard,
        _ => AffectedGuards::Both,
    }
}

struct Differences(Vec<ScopeDifference>);

impl Differences {
    fn push(
        &mut self,
        kind: ScopeDifferenceKind,
        guards: AffectedGuards,
        subject: ScopeSubject,
        change: ScopeChange,
        effect: ScopeEffect,
    ) {
        self.0.push(ScopeDifference {
            kind,
            guards,
            subject,
            change,
            effect,
        });
    }

    fn entries<T: PartialEq>(
        &mut self,
        kind: ScopeDifferenceKind,
        guards: AffectedGuards,
        (old, new): (&[T], &[T]),
        added: ScopeEffect,
        subject: impl Fn(&T) -> ScopeSubject,
    ) {
        let removed: ScopeEffect = match added {
            ScopeEffect::Widening => ScopeEffect::Narrowing,
            ScopeEffect::Narrowing => ScopeEffect::Widening,
            ScopeEffect::Neutral => ScopeEffect::Neutral,
        };
        for entry in new.iter().filter(|entry| !old.contains(entry)) {
            self.push(kind, guards, subject(entry), ScopeChange::Added, added);
        }
        for entry in old.iter().filter(|entry| !new.contains(entry)) {
            self.push(kind, guards, subject(entry), ScopeChange::Removed, removed);
        }
    }

    fn permission(
        &mut self,
        kind: ScopeDifferenceKind,
        guards: AffectedGuards,
        subject: ScopeSubject,
        (old, new): (bool, bool),
    ) {
        if old == new {
            return;
        }
        let (change, effect) = if new {
            (ScopeChange::Added, ScopeEffect::Widening)
        } else {
            (ScopeChange::Removed, ScopeEffect::Narrowing)
        };
        self.push(kind, guards, subject, change, effect);
    }

    fn thresholds(&mut self, old: &[Threshold], new: &[Threshold]) {
        let subject = |key: &str| ScopeSubject::Threshold {
            key: key.to_owned(),
        };
        let is_budget = |key: &str| key.starts_with("memory_guard.app_budgets[");
        for threshold in new {
            let key: &str = &threshold.key;
            let Some(earlier) = old.iter().find(|earlier| earlier.key == key) else {
                if !is_budget(key) {
                    self.push(
                        ScopeDifferenceKind::Threshold,
                        guards_of(key),
                        subject(key),
                        ScopeChange::Added,
                        ScopeEffect::Widening,
                    );
                }
                continue;
            };
            if earlier.value == threshold.value {
                continue;
            }
            let larger: bool = threshold.value > earlier.value;
            let effect: ScopeEffect = match direction(key) {
                Direction::Neutral => ScopeEffect::Neutral,
                Direction::Unordered => ScopeEffect::Widening,
                Direction::LargerIsWider if larger => ScopeEffect::Widening,
                Direction::SmallerIsWider if !larger => ScopeEffect::Widening,
                Direction::LargerIsWider | Direction::SmallerIsWider => ScopeEffect::Narrowing,
            };
            self.push(
                ScopeDifferenceKind::Threshold,
                guards_of(key),
                subject(key),
                ScopeChange::Changed {
                    from: earlier.value.to_string(),
                    to: threshold.value.to_string(),
                },
                effect,
            );
        }
        for threshold in old {
            let key: &str = &threshold.key;
            if !is_budget(key) && !new.iter().any(|later| later.key == key) {
                self.push(
                    ScopeDifferenceKind::Threshold,
                    guards_of(key),
                    subject(key),
                    ScopeChange::Removed,
                    ScopeEffect::Widening,
                );
            }
        }
    }

    fn fixed_settings(&mut self, old: &[Setting], new: &[Setting]) {
        let is_budget = |key: &str| key.starts_with("memory_guard.app_budgets[");
        let mut push = |key: &str, change: ScopeChange| {
            self.push(
                ScopeDifferenceKind::Threshold,
                guards_of(key),
                ScopeSubject::Threshold {
                    key: key.to_owned(),
                },
                change,
                ScopeEffect::Widening,
            );
        };
        for setting in new {
            match old.iter().find(|earlier| earlier.key == setting.key) {
                Some(earlier) if earlier.value == setting.value => {}
                Some(earlier) => push(
                    &setting.key,
                    ScopeChange::Changed {
                        from: earlier.value.clone(),
                        to: setting.value.clone(),
                    },
                ),
                None if is_budget(&setting.key) => {}
                None => push(&setting.key, ScopeChange::Added),
            }
        }
        for setting in old {
            if !is_budget(&setting.key) && !new.iter().any(|later| later.key == setting.key) {
                push(&setting.key, ScopeChange::Removed);
            }
        }
    }

    fn profile(&mut self, old: &PolicyScope, new: &PolicyScope) {
        if old.profile == new.profile {
            return;
        }
        let effect: ScopeEffect = match (
            old.profile_permits_intervention(),
            new.profile_permits_intervention(),
        ) {
            (false, true) => ScopeEffect::Widening,
            (true, false) => ScopeEffect::Narrowing,
            _ => ScopeEffect::Neutral,
        };
        self.push(
            ScopeDifferenceKind::Profile,
            AffectedGuards::Both,
            ScopeSubject::Profile,
            ScopeChange::Changed {
                from: old.profile.clone(),
                to: new.profile.clone(),
            },
            effect,
        );
    }

    fn protections(&mut self, old: &PolicyScope, new: &PolicyScope) {
        use ProtectionTable::{DiskGuardExclusions, MemoryGuard, Protections};
        let kind = ScopeDifferenceKind::ProtectedTargetException;
        let narrowing = ScopeEffect::Narrowing;
        let path_lists = [
            (
                Protections,
                AffectedGuards::DiskGuard,
                (&old.excluded_paths, &new.excluded_paths),
            ),
            (
                DiskGuardExclusions,
                AffectedGuards::DiskGuard,
                (&old.disk.excluded_paths, &new.disk.excluded_paths),
            ),
        ];
        for (table, guards, (before, after)) in path_lists {
            self.entries(kind, guards, (before, after), narrowing, |path| {
                ScopeSubject::ExcludedPath {
                    table,
                    path: path.clone(),
                }
            });
        }
        let memory = AffectedGuards::MemoryGuard;
        let bundle_lists = [
            (
                Protections,
                (&old.protected_bundle_ids, &new.protected_bundle_ids),
            ),
            (
                MemoryGuard,
                (
                    &old.memory.protected_bundle_ids,
                    &new.memory.protected_bundle_ids,
                ),
            ),
        ];
        for (table, (before, after)) in bundle_lists {
            self.entries(kind, memory, (before, after), narrowing, |bundle_id| {
                ScopeSubject::ProtectedBundleId {
                    table,
                    bundle_id: bundle_id.clone(),
                }
            });
        }
        let executable_lists = [
            (
                Protections,
                (
                    &old.protected_executable_paths,
                    &new.protected_executable_paths,
                ),
            ),
            (
                MemoryGuard,
                (
                    &old.memory.protected_executable_paths,
                    &new.memory.protected_executable_paths,
                ),
            ),
        ];
        for (table, (before, after)) in executable_lists {
            self.entries(kind, memory, (before, after), narrowing, |path| {
                ScopeSubject::ProtectedExecutablePath {
                    table,
                    path: path.clone(),
                }
            });
        }
        self.permission(
            kind,
            memory,
            ScopeSubject::ForegroundProtection,
            (
                !old.memory.protect_foreground,
                !new.memory.protect_foreground,
            ),
        );
    }

    fn roots(&mut self, old: &PolicyScope, new: &PolicyScope) {
        let kind = ScopeDifferenceKind::EligibleRoot;
        let widening = ScopeEffect::Widening;
        let disk = AffectedGuards::DiskGuard;
        let memory = AffectedGuards::MemoryGuard;
        self.entries(
            kind,
            disk,
            (&old.disk.volumes, &new.disk.volumes),
            widening,
            |selector| ScopeSubject::Volume {
                selector: selector.clone(),
            },
        );
        let roots = |scope: &PolicyScope| -> Vec<(RuleRef, ApprovedRoot)> {
            scope
                .disk
                .rules
                .iter()
                .flat_map(|rule| {
                    rule.roots
                        .iter()
                        .map(|root| (rule.reference.clone(), root.clone()))
                })
                .collect()
        };
        self.entries(
            kind,
            disk,
            (&roots(old), &roots(new)),
            widening,
            |(rule, root)| ScopeSubject::RuleRoot {
                rule: rule.clone(),
                root: root.clone(),
            },
        );
        self.entries(
            kind,
            memory,
            (&old.memory.eligible_groups, &new.memory.eligible_groups),
            widening,
            |group| ScopeSubject::EligibleGroup {
                group: group.clone(),
            },
        );
        self.entries(
            kind,
            memory,
            (&old.memory.app_budgets, &new.memory.app_budgets),
            widening,
            |budget| ScopeSubject::AppBudget {
                budget: budget.clone(),
            },
        );
    }

    fn classes(&mut self, old: &PolicyScope, new: &PolicyScope) {
        let kind = ScopeDifferenceKind::ActionClass;
        let widening = ScopeEffect::Widening;
        for (policy, guards) in [
            (PolicyId::DiskGuard, AffectedGuards::DiskGuard),
            (PolicyId::MemoryGuard, AffectedGuards::MemoryGuard),
        ] {
            self.entries(
                kind,
                guards,
                (&old.action_classes(policy), &new.action_classes(policy)),
                widening,
                |class| ScopeSubject::ActionClass {
                    class: class.clone(),
                },
            );
            self.entries(
                kind,
                guards,
                (&old.escalations(policy), &new.escalations(policy)),
                widening,
                |escalation| ScopeSubject::Escalation {
                    escalation: escalation.clone(),
                },
            );
        }
        self.permission(
            ScopeDifferenceKind::RecordingException,
            AffectedGuards::MemoryGuard,
            ScopeSubject::VolatileJournalOnCritical,
            (
                old.memory.allow_volatile_journal_on_critical,
                new.memory.allow_volatile_journal_on_critical,
            ),
        );
    }
}

pub fn difference(old: &PolicyScope, new: &PolicyScope) -> Vec<ScopeDifference> {
    let mut differences: Differences = Differences(Vec::new());
    differences.profile(old, new);
    differences.roots(old, new);
    differences.entries(
        ScopeDifferenceKind::ApprovedRule,
        AffectedGuards::DiskGuard,
        (
            &old.rules(PolicyId::DiskGuard),
            &new.rules(PolicyId::DiskGuard),
        ),
        ScopeEffect::Widening,
        |rule| ScopeSubject::ApprovedRule { rule: rule.clone() },
    );
    if old.disk.schedule != new.disk.schedule {
        let detail = |schedule: Option<&EvictionSchedule>| {
            schedule.map_or_else(
                || "off".to_owned(),
                |schedule| {
                    format!(
                        "interval={}ns quiet={}ns bytes={} units={} rules={}",
                        schedule.interval,
                        schedule.quiet_period,
                        schedule.byte_limit,
                        schedule.unit_limit,
                        schedule
                            .approved_rules
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                },
            )
        };
        differences.push(
            ScopeDifferenceKind::Threshold,
            AffectedGuards::DiskGuard,
            ScopeSubject::Threshold {
                key: "disk_guard.schedule".to_owned(),
            },
            ScopeChange::Changed {
                from: detail(old.disk.schedule.as_ref()),
                to: detail(new.disk.schedule.as_ref()),
            },
            if new.disk.schedule.is_some() {
                ScopeEffect::Widening
            } else {
                ScopeEffect::Narrowing
            },
        );
    }
    differences.classes(old, new);
    differences.protections(old, new);
    differences.thresholds(&old.agent_thresholds, &new.agent_thresholds);
    differences.thresholds(&old.disk.thresholds, &new.disk.thresholds);
    differences.thresholds(&old.memory.thresholds, &new.memory.thresholds);
    differences.fixed_settings(&old.fixed_settings, &new.fixed_settings);
    differences.0
}

pub fn effect_on(differences: &[ScopeDifference], policy: PolicyId) -> ScopeEffect {
    let effects = || {
        differences
            .iter()
            .filter(|difference| difference.guards.includes(policy))
            .map(|difference| difference.effect)
    };
    if effects().any(|effect| effect == ScopeEffect::Widening) {
        ScopeEffect::Widening
    } else if effects().any(|effect| effect == ScopeEffect::Narrowing) {
        ScopeEffect::Narrowing
    } else {
        ScopeEffect::Neutral
    }
}
