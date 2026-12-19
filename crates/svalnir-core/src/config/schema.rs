use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use super::path::ConfigPath;
use crate::id::RuleId;
use crate::quantity::{Bytes, EntryCount, Nanoseconds};

pub const SCHEMA_VERSION: u32 = 1;

macro_rules! text_enum {
    (
        $(#[$meta:meta])*
        $name:ident { $($(#[$variant_meta:meta])* $variant:ident => $text:literal),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            pub fn from_text(text: &str) -> Option<Self> {
                match text {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

text_enum! {
    Profile {
        Observe => "observe",
        Balanced => "balanced",
        Aggressive => "aggressive",
    }
}

text_enum! {
    GlobalTrigger {
        Critical => "critical",
    }
}

text_enum! {
    AutomaticMode {
        Permanent => "permanent",
    }
}

text_enum! {
    RestartPolicy {
        Never => "never",
    }
}

text_enum! {
    EligibleGroup {
        BackgroundUserApplications => "background-user-applications",
        ManagedJobs => "managed-jobs",
    }
}

macro_rules! text_identifier {
    ($(#[$meta:meta])* $name:ident, $max:literal, $extra:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub const MAX_LENGTH: usize = $max;

            pub fn new(text: &str) -> Option<Self> {
                let accepted: bool = !text.is_empty()
                    && text.len() <= Self::MAX_LENGTH
                    && text.chars().all(|character: char| {
                        character.is_ascii_alphanumeric() || $extra.contains(character)
                    });
                accepted.then(|| Self(text.to_owned()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

text_identifier! {
    VolumeSelector, 128, "._:-"
}

text_identifier! {
    BundleId, 255, ".-_"
}

text_identifier! {
    AppBudgetId, 128, "._:-"
}

impl VolumeSelector {
    pub(super) fn startup_data() -> Self {
        Self("startup-data".to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AgentConfig {
    pub profile: Profile,
    pub sample_interval: Duration,
    pub pressure_sample_interval: Duration,
    pub decision_sample_max_age: Duration,
    pub max_qualifying_sample_gap: Duration,
    pub plan_ttl: Duration,
    pub manual_plan_ttl: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Protections {
    pub excluded_paths: Vec<ConfigPath>,
    pub protected_bundle_ids: Vec<BundleId>,
    pub protected_executable_paths: Vec<ConfigPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one key of the configuration schema"
)]
pub struct DiskExclusions {
    pub paths: Vec<ConfigPath>,
    pub protect_archives: bool,
    pub protect_backups: bool,
    pub protect_databases: bool,
    pub protect_model_weights: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiskGuard {
    pub enabled: bool,
    pub volumes: Vec<VolumeSelector>,
    pub warn_below: Bytes,
    pub reclaim_below: Bytes,
    pub emergency_below: Bytes,
    pub recover_above: Bytes,
    pub sustain_for: Duration,
    pub emergency_sustain_for: Duration,
    pub recovery_stable_for: Duration,
    pub batch_limit: Bytes,
    pub pass_limit: Bytes,
    pub incident_limit: Bytes,
    pub batch_item_limit: EntryCount,
    pub pass_item_limit: EntryCount,
    pub incident_item_limit: EntryCount,
    pub pass_time_limit: Duration,
    pub max_passes_per_incident: NonZeroU32,
    pub pass_cooldown: Duration,
    pub observe_after_action: Duration,
    pub no_effect_backoff: Duration,
    pub automatic_mode: AutomaticMode,
    pub approved_rules: Vec<RuleId>,
    pub exclusions: DiskExclusions,
    pub schedule: Option<EvictionSchedule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct EvictionSchedule {
    pub interval: Nanoseconds,
    pub byte_limit: Bytes,
    pub unit_limit: EntryCount,
    pub quiet_period: Nanoseconds,
    pub approved_rules: Vec<RuleId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppBudget {
    pub id: AppBudgetId,
    pub bundle_id: BundleId,
    pub footprint_soft: Bytes,
    pub footprint_stop: Bytes,
    pub footprint_recover: Bytes,
    pub over_limit_for: Duration,
    pub cooldown: Duration,
    pub restart: RestartPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one key of the configuration schema"
)]
pub struct MemoryGuard {
    pub enabled: bool,
    pub global_trigger: GlobalTrigger,
    pub sustain_for: Duration,
    pub grace_period: Duration,
    pub observe_after_action: Duration,
    pub recovery_stable_for: Duration,
    pub max_applications_per_incident: NonZeroU32,
    pub protect_foreground: bool,
    pub allow_force_quit: bool,
    pub allow_volatile_journal_on_critical: bool,
    pub eligible_groups: Vec<EligibleGroup>,
    pub protected_bundle_ids: Vec<BundleId>,
    pub protected_executable_paths: Vec<ConfigPath>,
    pub app_budgets: Vec<AppBudget>,
    pub idle_sessions: Vec<IdleSessionEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleSessionEntry {
    pub agent: crate::session::AgentKind,
    pub idle_period: Duration,
}

pub const MIN_IDLE_PERIOD: Duration = Duration::from_mins(30);

pub const MAX_IDLE_PERIOD: Duration = Duration::from_hours(7 * 24);

pub const MIN_QUIET_PERIOD: Duration = Duration::from_hours(1);

pub const MAX_QUIET_PERIOD: Duration = Duration::from_hours(90 * 24);

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectCleanup {
    pub quiet_period: Duration,
    pub paseo_agents: bool,
    pub paseo_executable: Option<ConfigPath>,
    pub search_roots: Vec<String>,
    pub claude_config_dirs: Vec<ConfigPath>,
    pub worktree_tool_folders: bool,
    pub worktree_default_branches: Vec<String>,
    pub busy_markers: Vec<String>,
    pub layouts: Vec<UserLayout>,
}

pub const MAX_SEARCH_ROOTS: usize = 16;

pub const MAX_CLAUDE_CONFIG_DIRS: usize = 8;

pub const MAX_BUSY_MARKERS: usize = 8;

pub const MAX_DEFAULT_BRANCHES: usize = 8;

pub const MAX_BRANCH_NAME_BYTES: usize = 255;

#[must_use]
pub fn is_branch_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_BRANCH_NAME_BYTES || name == "@" {
        return false;
    }
    let printable: bool = bytes.iter().all(|byte| {
        byte.is_ascii_graphic() && !matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    });
    if !printable || name.contains("..") || name.contains("@{") || name.contains("//") {
        return false;
    }
    if name.starts_with('-') || name.starts_with('/') || name.ends_with('/') || name.ends_with('.')
    {
        return false;
    }
    name.split('/').all(|component| {
        let bytes: &[u8] = component.as_bytes();
        let lock: bool =
            bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".lock");
        !component.starts_with('.') && !lock
    })
}

pub const MAX_USER_LAYOUTS: usize = 16;

pub const MAX_LAYOUT_ENTRIES: usize = 8;

pub const SKIPPED_DIRECTORY_NAMES: [&str; 5] = [".git", ".hg", ".jj", ".svn", ".cache"];

pub const MAX_LAYOUT_DIRECTORY_NAMES: usize = 3;

pub const MAX_MARKER_COMPONENTS: usize = 4;

pub const KEPT_OUT_LAYOUT_NAMES: [&str; 12] = [
    "zig-out",
    "deps",
    "_build",
    "vendor",
    "tmp",
    "_opam",
    ".hypothesis",
    ".terragrunt-cache",
    ".terraform",
    ".wrangler",
    "Saved",
    "UserSettings",
];

pub const PROTECTED_HOME_NAMES: [&str; 11] = [
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "Library",
    "Applications",
    "Mobile Documents",
    "CloudStorage",
];

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserLayout {
    pub directory: String,
    pub markers: Vec<String>,
    pub inner_marker: Option<String>,
    pub protected: Vec<String>,
    pub quiet_period: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheLocation {
    pub rule: String,
    pub path: ConfigPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CacheCleanup {
    pub locations: Vec<CacheLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cleanup {
    pub projects: ProjectCleanup,
    pub caches: CacheCleanup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct History {
    pub retention: Duration,
    pub max_database_size: Bytes,
    pub redact_exported_paths: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CodingAgents {
    pub allow_changes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuardedFolder {
    Desktop,
    Documents,
    Downloads,
}

impl GuardedFolder {
    pub const ALL: [Self; 3] = [Self::Desktop, Self::Documents, Self::Downloads];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Documents => "documents",
            Self::Downloads => "downloads",
        }
    }

    pub const fn folder_name(self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::Documents => "Documents",
            Self::Downloads => "Downloads",
        }
    }

    pub fn from_text(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|folder| folder.as_str() == text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanSettings {
    pub scheduled_root: Option<ConfigPath>,
    pub scheduled_interval: Duration,
    pub inspection_interval: Option<Duration>,
    pub guarded_folders: Vec<GuardedFolder>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Privacy {
    pub telemetry: bool,
    pub include_command_arguments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConfig {
    pub(super) template_revision: u32,
    pub(super) agent: AgentConfig,
    pub(super) protections: Protections,
    pub(super) disk_guard: DiskGuard,
    pub(super) memory_guard: MemoryGuard,
    pub(super) cleanup: Cleanup,
    pub(super) coding_agents: CodingAgents,
    pub(super) scan: ScanSettings,
    pub(super) history: History,
    pub(super) privacy: Privacy,
    pub(super) explicit: BTreeSet<String>,
}

impl ValidatedConfig {
    pub const fn schema_version(&self) -> u32 {
        SCHEMA_VERSION
    }

    pub const fn template_revision(&self) -> u32 {
        self.template_revision
    }

    pub const fn agent(&self) -> &AgentConfig {
        &self.agent
    }

    pub const fn protections(&self) -> &Protections {
        &self.protections
    }

    pub const fn disk_guard(&self) -> &DiskGuard {
        &self.disk_guard
    }

    pub const fn memory_guard(&self) -> &MemoryGuard {
        &self.memory_guard
    }

    pub const fn cleanup(&self) -> &Cleanup {
        &self.cleanup
    }

    pub const fn coding_agents(&self) -> &CodingAgents {
        &self.coding_agents
    }

    pub const fn scan(&self) -> &ScanSettings {
        &self.scan
    }

    pub fn guarded_folders_chosen(&self) -> bool {
        self.explicit.contains("scan.guarded_folders")
    }

    pub const fn history(&self) -> &History {
        &self.history
    }

    pub const fn privacy(&self) -> &Privacy {
        &self.privacy
    }

    pub fn is_explicit(&self, key_path: &str) -> bool {
        self.explicit.contains(key_path)
    }

    pub fn explicit_keys(&self) -> impl Iterator<Item = &str> {
        self.explicit.iter().map(String::as_str)
    }

    pub fn unprotected_personal_folders(
        &self,
        home: Option<&std::path::Path>,
    ) -> Vec<&'static str> {
        let lower = |component: &str| component.to_ascii_lowercase();
        let covers = |path: &ConfigPath, folder: &ConfigPath| {
            if path.base() == folder.base() {
                let path: Vec<String> = path.components().map(lower).collect();
                let folder: Vec<String> = folder.components().map(lower).collect();
                return folder.starts_with(&path);
            }
            let expanded = |value: &ConfigPath| {
                home.and_then(|home| value.expand(home).ok())
                    .map(|expanded| expanded.to_string_lossy().to_ascii_lowercase())
            };
            match (expanded(path), expanded(folder)) {
                (Some(path), Some(folder)) => {
                    std::path::Path::new(&folder).starts_with(std::path::Path::new(&path))
                }
                _ => false,
            }
        };
        super::PERSONAL_FOLDERS
            .into_iter()
            .filter(|text| {
                ConfigPath::parse(text).is_ok_and(|folder| {
                    !self
                        .protections
                        .excluded_paths
                        .iter()
                        .any(|path| covers(path, &folder))
                })
            })
            .collect()
    }
}
