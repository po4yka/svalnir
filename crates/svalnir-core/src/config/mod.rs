mod check;
mod exclusions;
mod finding;
mod layout;
mod locations;
mod path;
mod reader;
mod schema;
mod template;
#[cfg(test)]
mod tests;
mod validate;

pub use check::{CheckId, CheckOutcome, CheckReport, CheckStatus};
pub use exclusions::{
    Exclusion, ExclusionEditError, ExclusionScope, MonitoringSchedule, add_exclusion,
    add_protected_executable, exclusions, is_default_protection, remove_exclusion,
    remove_protected_executable, set_guarded_folders,
};
pub use finding::{Finding, FindingCode, Location};
pub use layout::glob_matches;
pub use locations::{CACHE_LOCATION_RULES, MAX_CACHE_LOCATIONS};
pub use path::{ConfigPath, ConfigPathError, ExpandPathError, MAX_PATH_BYTES, PathBase};
pub use reader::{MAX_FINDINGS, MAX_LIST_ENTRIES};
pub use schema::{
    AgentConfig, AppBudget, AppBudgetId, AutomaticMode, BundleId, CacheCleanup, CacheLocation,
    Cleanup, CodingAgents, DiskExclusions, DiskGuard, EligibleGroup, EvictionSchedule,
    GlobalTrigger, GuardedFolder, History, IdleSessionEntry, KEPT_OUT_LAYOUT_NAMES,
    MAX_BRANCH_NAME_BYTES, MAX_BUSY_MARKERS, MAX_CLAUDE_CONFIG_DIRS, MAX_DEFAULT_BRANCHES,
    MAX_IDLE_PERIOD, MAX_LAYOUT_DIRECTORY_NAMES, MAX_LAYOUT_ENTRIES, MAX_MARKER_COMPONENTS,
    MAX_QUIET_PERIOD, MAX_SEARCH_ROOTS, MAX_USER_LAYOUTS, MIN_IDLE_PERIOD, MIN_QUIET_PERIOD,
    MemoryGuard, PROTECTED_HOME_NAMES, Privacy, Profile, ProjectCleanup, Protections,
    RestartPolicy, SCHEMA_VERSION, SKIPPED_DIRECTORY_NAMES, ScanSettings, UserLayout,
    ValidatedConfig, VolumeSelector, is_branch_name,
};
pub use template::{PERSONAL_FOLDERS, TEMPLATE_REVISION};
pub use validate::{MAX_APP_BUDGETS, MAX_DOCUMENT_BYTES, Validation, parse_and_validate};
