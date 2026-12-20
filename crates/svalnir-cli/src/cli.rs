//! Argument definitions for the `svalnir` command.
//!
//! This module only describes and parses arguments. It makes no policy
//! decision and has no side effect. `docs/INTERFACES.md` owns the contract.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use svalnir_core::byte_size::parse_byte_size;
use svalnir_core::duration::parse_duration;
use svalnir_core::quantity::Bytes;
use svalnir_core::storage::FileKind;

/// Parses a duration that is longer than zero.
///
/// A zero wait, grace period, or pause has no meaning, and a zero grace period
/// would make `--force-after-timeout` an immediate force.
fn positive_duration(text: &str) -> Result<Duration, String> {
    let duration: Duration = parse_duration(text).map_err(|error| error.to_string())?;
    if duration.is_zero() {
        return Err(format!("the duration `{text}` must be longer than zero"));
    }
    Ok(duration)
}

/// Local macOS resource manager.
#[derive(Debug, Parser)]
#[command(name = "svalnir", version, about, propagate_version = true)]
pub struct Cli {
    #[command(flatten)]
    pub common: CommonOptions,
    #[command(subcommand)]
    pub command: Command,
}

/// Options that each command accepts.
#[derive(Debug, Args)]
pub struct CommonOptions {
    /// Output encoding. `ndjson` applies only to streaming commands.
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    pub format: Format,
    /// Maximum time that the client waits. It does not cancel admitted work.
    /// For `operations cancel`, it bounds the wait for the agent; after it,
    /// the client writes the stop fence itself.
    #[arg(long, global = true, value_name = "DURATION", value_parser = positive_duration)]
    pub timeout: Option<Duration>,
    /// Color of the human-readable output. Machine output has no color.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
}

/// Output encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable text.
    Text,
    /// One versioned JSON value.
    Json,
    /// One JSON event on each line.
    Ndjson,
}

/// Color selection for human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Summarize disk, memory, agent, and policy state.
    Status,
    /// Analyze a selected storage scope.
    Scan(ScanArgs),
    /// Inspect a recorded scan and the capacity of the startup data volume.
    Report(ReportArgs),
    /// Find the groups of files with the same content, and show a saved
    /// result. The command changes no file of the user.
    Duplicates {
        #[command(subcommand)]
        command: DuplicatesCommand,
    },
    /// Show the free and available space of the volume of the home directory.
    Disk(DiskArgs),
    /// Prepare, inspect, and apply a cleanup plan.
    Clean {
        #[command(subcommand)]
        command: CleanCommand,
    },
    /// Stream live resource observations.
    Monitor(MonitorArgs),
    /// Show memory pressure, composition, and growth signals.
    Memory {
        #[command(subcommand)]
        command: MemoryCommand,
    },
    /// Show global swap usage and recent activity.
    Swap {
        #[command(subcommand)]
        command: SwapCommand,
    },
    /// Rank, inspect, and stop verified application or process targets.
    Processes {
        #[command(subcommand)]
        command: ProcessesCommand,
    },
    /// Plan the uninstall of one installed application through the Trash.
    Apps {
        #[command(subcommand)]
        command: AppsCommand,
    },
    /// Query, await, cancel, or acknowledge an admitted operation.
    Operations {
        #[command(subcommand)]
        command: OperationsCommand,
    },
    /// Guide the first run: capabilities, project folders, and search roots.
    /// It enables no guard and no rule and registers no service.
    Setup,
    /// Remove each registered part of Svalnir from this host. The state
    /// directory and the log stay unless `--remove-state` is given.
    Uninstall(UninstallArgs),
    /// Manage the state directory of this build.
    State {
        #[command(subcommand)]
        command: StateCommand,
    },
    /// Make or remove the link of this command in `~/.local/bin`.
    Cli {
        #[command(subcommand)]
        command: CliCommand,
    },
    /// Manage the Svalnir background service.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Inspect and manage standing policies.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Validate, show, and activate configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Inspect actions and observed outcomes.
    History(HistoryArgs),
    /// Diagnose permissions, service identity, APIs, and degraded state.
    Doctor(DoctorArgs),
    /// Generate a shell completion script.
    Completions(CompletionsArgs),
    /// Display the license of Svalnir.
    License,
    /// Serve the Model Context Protocol on stdin and stdout for a coding
    /// agent. A plan is applied only through the path of `clean apply`.
    Mcp,
}

impl Command {
    /// The command words, for example `clean apply`.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Scan(arguments) => match arguments.command {
                Some(ScanCommand::List(_)) => "scan list",
                Some(ScanCommand::Diff(_)) => "scan diff",
                None => "scan",
            },
            Self::Report(_) => "report",
            Self::Duplicates { command } => match command {
                DuplicatesCommand::Find(_) => "duplicates find",
                DuplicatesCommand::Show(_) => "duplicates show",
            },
            Self::Disk(_) => "disk",
            Self::Clean { command } => match command {
                CleanCommand::Inspect(_) => "clean inspect",
                CleanCommand::Plan(_) => "clean plan",
                CleanCommand::Show(_) => "clean show",
                CleanCommand::Apply(_) => "clean apply",
                CleanCommand::Explain(_) => "clean explain",
            },
            Self::Monitor(_) => "monitor",
            Self::Memory {
                command: MemoryCommand::Status,
            } => "memory status",
            Self::Swap {
                command: SwapCommand::Status,
            } => "swap status",
            Self::Processes { command } => match command {
                ProcessesCommand::Top(_) => "processes top",
                ProcessesCommand::Show(_) => "processes show",
                ProcessesCommand::Stop(_) => "processes stop",
                ProcessesCommand::Sessions(_) => "processes sessions",
            },
            Self::Apps {
                command: AppsCommand::Uninstall(_),
            } => "apps uninstall",
            Self::Apps {
                command: AppsCommand::Storage,
            } => "apps storage",
            Self::Apps {
                command: AppsCommand::Orphans,
            } => "apps orphans",
            Self::Operations { command } => match command {
                OperationsCommand::Show(_) => "operations show",
                OperationsCommand::Wait(_) => "operations wait",
                OperationsCommand::Cancel(_) => "operations cancel",
                OperationsCommand::Acknowledge(_) => "operations acknowledge",
            },
            Self::Setup => "setup",
            Self::Uninstall(_) => "uninstall",
            Self::State {
                command: StateCommand::CheckUpgrade,
            } => "state check-upgrade",
            Self::State {
                command: StateCommand::SetAside(_),
            } => "state set-aside",
            Self::Cli { command } => match command {
                CliCommand::Link => "cli link",
                CliCommand::Unlink => "cli unlink",
            },
            Self::Agent { command } => match command {
                AgentCommand::Install(_) => "agent install",
                AgentCommand::Status => "agent status",
                AgentCommand::Pause(_) => "agent pause",
                AgentCommand::Resume => "agent resume",
                AgentCommand::Uninstall(_) => "agent uninstall",
            },
            Self::Policy { command } => match command {
                PolicyCommand::List => "policy list",
                PolicyCommand::Show(_) => "policy show",
                PolicyCommand::Rules => "policy rules",
                PolicyCommand::Enable(_) => "policy enable",
                PolicyCommand::Disable(_) => "policy disable",
                PolicyCommand::Simulate(_) => "policy simulate",
                PolicyCommand::Rearm(_) => "policy rearm",
            },
            Self::Config { command } => match command {
                ConfigCommand::Validate(_) => "config validate",
                ConfigCommand::Show(_) => "config show",
                ConfigCommand::Apply(_) => "config apply",
                ConfigCommand::Exclusions { command } => match command {
                    ExclusionsCommand::List(_) => "config exclusions list",
                    ExclusionsCommand::Add(_) => "config exclusions add",
                    ExclusionsCommand::Remove(_) => "config exclusions remove",
                },
            },
            Self::History(_) => "history",
            Self::Doctor(_) => "doctor",
            Self::Completions(_) => "completions",
            Self::License => "license",
            Self::Mcp => "mcp",
        }
    }

    /// Whether the command emits a stream of events.
    pub fn is_streaming(&self) -> bool {
        matches!(self, Self::Monitor(_))
    }
}

/// The state directory.
#[derive(Debug, Subcommand)]
pub enum StateCommand {
    #[command(about = "Check the stopped installation before an upgrade")]
    CheckUpgrade,
    /// Move a state directory that this build does not read to a name
    /// beside it, with the version and the date. Nothing is removed.
    SetAside(StateSetAsideArgs),
}

/// Options of `state set-aside`.
#[derive(Debug, Args)]
pub struct StateSetAsideArgs {
    /// Approve the set-aside without a prompt.
    #[arg(long)]
    pub yes: bool,
}

/// The link of the CLI.
#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Make the symbolic link `~/.local/bin/svalnir` to the `svalnir`
    /// executable of this installation. An existing object at that path is
    /// never replaced.
    Link,
    /// Remove `~/.local/bin/svalnir` when it is the link that `cli link`
    /// makes. Each other object stays.
    Unlink,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct ScanArgs {
    #[command(subcommand)]
    pub command: Option<ScanCommand>,
    #[arg(
        required = true,
        help = "Root of the storage scope. Give a directory named `list` or `diff` as `./list` or `./diff`."
    )]
    pub path: Option<PathBuf>,
    /// Retain the scan catalog for later reports and plans.
    #[arg(long)]
    pub save: bool,
    /// Stop the scan after this duration, for example `90s` or `10m`. The
    /// result then has partial coverage, the completion `deadline_reached`,
    /// and the totals of the measured part.
    #[arg(long = "max-duration", value_name = "DURATION", value_parser = positive_duration)]
    pub max_duration: Option<Duration>,
    /// Measure the entries on this many threads, from 1 to 8. The count
    /// changes the time of the scan, not its result. The default is the
    /// smaller of 4 and the number of processors.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=i64::from(svalnir_agent::scan::MAX_SCAN_WORKERS)))]
    pub workers: Option<u32>,
    #[command(flatten)]
    pub review: FileReviewArgs,
}

#[derive(Debug, Subcommand)]
pub enum ScanCommand {
    #[command(
        about = "List the saved scans, newest first, with the root, the time, the totals, and the coverage. Read-only."
    )]
    List(ScanListArgs),
    #[command(
        about = "Compare two saved scans of one root: the change of the totals, of each storage category, and of each direct child of the root. Read-only."
    )]
    Diff(ScanDiffArgs),
}

#[derive(Debug, Args)]
pub struct ScanListArgs {
    #[arg(long, value_name = "N", help = "The largest number of saved scans to list, from 1 to 100.", default_value_t = svalnir_agent::client::scan_compare::DEFAULT_SCAN_LIST_LIMIT, value_parser = clap::value_parser!(u32).range(1..=i64::from(svalnir_agent::client::scan_compare::MAX_SCAN_LIST_LIMIT)))]
    pub limit: u32,
}

#[derive(Debug, Args)]
pub struct ScanDiffArgs {
    #[arg(help = "The ID of the earlier saved scan.")]
    pub before: String,
    #[arg(
        help = "The ID of the later saved scan. Each change is its figure minus the figure of the earlier scan."
    )]
    pub after: String,
}

/// The duplicate detection and its saved results.
#[derive(Debug, Subcommand)]
pub enum DuplicatesCommand {
    /// Find the groups of regular files with the same content below a
    /// directory, or among the large files of a saved scan. Each file is
    /// opened for reading only; a hard-linked, dataless, protected, or
    /// repository file is not examined.
    Find(DuplicatesFindArgs),
    /// Show a saved duplicate result.
    Show(DuplicatesShowArgs),
}

#[derive(Debug, Args)]
pub struct DuplicatesFindArgs {
    /// The directory to examine.
    pub path: Option<PathBuf>,
    /// Examine the large files of this saved scan instead of a directory.
    #[arg(long, value_name = "SCAN_ID")]
    pub scan: Option<String>,
    /// Examine only files with at least this logical size, for example
    /// `10MiB`. The default is `1MiB`.
    #[arg(long = "min-size", value_name = "SIZE", value_parser = positive_byte_size)]
    pub min_size: Option<Bytes>,
    /// Stop the detection after this duration, for example `10m`. The result
    /// then has the completion `deadline_reached`.
    #[arg(long = "max-duration", value_name = "DURATION", value_parser = positive_duration)]
    pub max_duration: Option<Duration>,
    /// Save the result in the state directory for `duplicates show` and for
    /// `clean plan --duplicates`.
    #[arg(long)]
    pub save: bool,
}

#[derive(Debug, Args)]
pub struct DuplicatesShowArgs {
    /// The ID of a saved duplicate result.
    pub result: String,
}

/// Parses a byte size above zero.
fn positive_byte_size(text: &str) -> Result<Bytes, String> {
    let bytes: Bytes = byte_size(text)?;
    if bytes == Bytes::ZERO {
        return Err("the size must be above zero".to_owned());
    }
    Ok(bytes)
}

/// The filters of the large-file review of `scan` and `report`. With a
/// filter, the result has the largest files that match each filter.
#[derive(Debug, Clone, Default, Args)]
pub struct FileReviewArgs {
    /// Show only large files of this kind: video, audio, image, pdf,
    /// archive, document, model, `virtual_machine`, or other. Repeat it for
    /// more kinds.
    #[arg(long = "kind", value_name = "KIND", value_parser = file_kind)]
    pub kinds: Vec<FileKind>,
    /// Show only large files with at least this allocated size, for example
    /// `1GiB`.
    #[arg(long = "min-size", value_name = "SIZE", value_parser = byte_size)]
    pub min_size: Option<Bytes>,
    /// Show only large files whose last modification is older than this
    /// duration, for example `90d`. The access time is shown, not compared.
    #[arg(long = "older-than", value_name = "DURATION", value_parser = positive_duration)]
    pub older_than: Option<Duration>,
    #[arg(long)]
    pub installers: bool,
}

impl FileReviewArgs {
    /// Whether a filter is given.
    pub fn is_requested(&self) -> bool {
        !self.kinds.is_empty()
            || self.min_size.is_some()
            || self.older_than.is_some()
            || self.installers
    }
}

/// Parses a file kind of the large-file review.
fn file_kind(text: &str) -> Result<FileKind, String> {
    FileKind::from_id(text).ok_or_else(|| {
        format!("`{text}` is not a file kind: use video, audio, image, pdf, archive, document, model, virtual_machine, or other")
    })
}

/// The shortest interval between two samples of `monitor`. The kernel gives
/// cached host statistics to a process that reads them more frequently.
pub const MIN_MONITOR_INTERVAL: Duration = Duration::from_secs(1);

/// The longest interval between two samples of `monitor`.
pub const MAX_MONITOR_INTERVAL: Duration = Duration::from_secs(3600);

/// Parses the sample interval of `monitor`.
fn monitor_interval(text: &str) -> Result<Duration, String> {
    let interval: Duration = positive_duration(text)?;
    if !(MIN_MONITOR_INTERVAL..=MAX_MONITOR_INTERVAL).contains(&interval) {
        return Err(format!("the interval `{text}` must be from 1s to 1h"));
    }
    Ok(interval)
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// Time between two samples, from 1s to 1h.
    #[arg(long, value_name = "DURATION", default_value = "2s", value_parser = monitor_interval)]
    pub interval: Duration,
}

/// The longest window of the capacity history of `report`.
pub const MAX_REPORT_WINDOW: Duration = Duration::from_hours(30 * 24);

/// Parses the window of the capacity history of `report`.
fn report_window(text: &str) -> Result<Duration, String> {
    let window: Duration = positive_duration(text)?;
    if window > MAX_REPORT_WINDOW {
        return Err(format!("the window `{text}` must be at most 30d"));
    }
    Ok(window)
}

/// Parses a byte size, for example `20GiB`.
fn byte_size(text: &str) -> Result<Bytes, String> {
    parse_byte_size(text).map_err(|error| error.to_string())
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Identifier of a recorded scan. Without it, the capacity report uses
    /// the newest saved scan of the startup data volume.
    #[arg(long, value_name = "SCAN_ID")]
    pub scan: Option<String>,
    /// Window of the capacity history, up to 30d.
    #[arg(long, value_name = "DURATION", default_value = "24h", value_parser = report_window)]
    pub window: Duration,
    /// Largest number of capacity samples in the history.
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = 2_000,
        value_parser = clap::value_parser!(u32).range(1..=10_000)
    )]
    pub limit: u32,
    /// Available capacity of the estimate. Default: `disk_guard.warn_below`
    /// of the active policy, or of the template when no policy is active.
    #[arg(long, value_name = "SIZE", value_parser = byte_size)]
    pub threshold: Option<Bytes>,
    #[command(flatten)]
    pub review: FileReviewArgs,
    #[arg(long)]
    pub device_backups: bool,
}

#[derive(Debug, Args)]
pub struct DiskArgs {
    /// Print a warning only when the available capacity is below SIZE, for
    /// example `20GiB`, and print nothing otherwise. In this mode each
    /// error goes to stderr and the exit status is 0, so a hook never
    /// fails.
    #[arg(long, value_name = "SIZE")]
    pub warn_below: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum CleanCommand {
    /// Report what a reviewed rule finds and why. This command changes no
    /// file.
    Inspect(CleanInspectArgs),
    /// Prepare a bounded cleanup plan. This command changes no file.
    Plan(CleanPlanArgs),
    /// Explain the targets, estimates, exclusions, and expiry of a plan.
    Show(PlanRef),
    /// Revalidate and execute an authorized plan.
    Apply(CleanApplyArgs),
    /// Explain which rule claims a path and why. This command changes no
    /// file.
    Explain(CleanExplainArgs),
}

#[derive(Debug, Args)]
pub struct CleanExplainArgs {
    /// The path to explain. A relative path is relative to the invocation
    /// directory.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct LocalTrashArgs {
    #[arg(
        long,
        value_name = "OPERATION_ID",
        help = "Restore items from this recorded transfer to Trash.",
        required_if_eq("mode", "restore"),
        conflicts_with_all = ["scan", "trash", "profile", "rule", "duplicates", "include_clear"]
    )]
    pub operation: Option<String>,
    #[arg(
        long,
        help = "Review the local Trash for permanent removal. Select listed names with --entry NAME.",
        conflicts_with_all = ["scan", "profile", "rule", "duplicates", "include_clear"]
    )]
    pub trash: bool,
}

#[derive(Debug, Args)]
pub struct CleanPlanArgs {
    #[command(flatten)]
    pub local_trash: LocalTrashArgs,
    /// Saved scan for a manual Trash or permanent selection. Omit it
    /// for local Trash review, restore, duplicate results, and rule plans.
    #[arg(long, value_name = "SCAN_ID")]
    pub scan: Option<String>,
    /// Selection preset that filters candidates: `developer`,
    /// `low-regret`, or `rebuildable`. It grants no authority. With
    /// `--mode evict` and no `--rule`, the preset selects the rules of one
    /// plan.
    #[arg(long, value_name = "PRESET")]
    pub profile: Option<String>,
    /// Removal mode.
    #[arg(long, value_enum, default_value_t = CleanMode::Trash)]
    pub mode: CleanMode,
    /// Reviewed cleanup rule. The `owner` mode requires it, and the `evict`
    /// mode requires it or `--profile`. The `trash` mode accepts
    /// `git.linked-worktree` only, with `--worktree`.
    #[arg(long, value_name = "RULE_ID", required_if_eq("mode", "owner"))]
    pub rule: Option<String>,
    /// Consent to a clear rule: the plan removes cache data of the
    /// producer, also data that a project uses now. The `owner` mode
    /// accepts it for a rule whose owner command has the kind `clear`, and
    /// the `evict` mode for a clear rule of the registry, which requires
    /// it.
    #[arg(long)]
    pub include_clear: bool,
    /// Repeat for each exact scan path or top-level Trash name. Without
    /// entries a scan or local Trash review lists candidates. Restore
    /// selects all supported items of the recorded transfer by default.
    #[arg(long = "entry", value_name = "PATH_OR_NAME")]
    pub entries: Vec<PathBuf>,
    #[command(flatten)]
    pub projects: ProjectRootArgs,
    /// Also select the units of a project whose activity state is `active`.
    /// A `busy` project is never selected. Only `--rule
    /// project.dependency-directory` accepts it.
    #[arg(long)]
    pub include_active: bool,
    /// Also select a distinctive directory with no project marker of a
    /// layout that permits it, such as `.venv` with `pyvenv.cfg`, as a unit
    /// of its unmarked layout name. Each other check applies. Only `--rule
    /// project.dependency-directory` accepts it, for a manual plan only.
    #[arg(long)]
    pub allow_unmarked: bool,
    /// Leave out each candidate whose estimate of reclaimable bytes is
    /// smaller than SIZE. Only `--rule project.dependency-directory`
    /// accepts it.
    #[arg(long, value_name = "SIZE", value_parser = byte_size)]
    pub min_size: Option<Bytes>,
    /// Select candidates in the order of regret until the sum of their
    /// reclaim estimates reaches SIZE of available capacity on the startup
    /// data volume. The sum is an estimate. Only `--mode evict --profile`
    /// with no `--rule` accepts it.
    #[arg(long, value_name = "SIZE", value_parser = byte_size)]
    pub until_available: Option<Bytes>,
    #[command(flatten)]
    pub worktree: WorktreeArgs,
    /// Move copies of the groups of this saved duplicate result to the
    /// Trash: each `--entry` names one copy, and the plan keeps one copy of
    /// each group. Only with `--mode trash`.
    #[arg(long, value_name = "RESULT_ID")]
    pub duplicates: Option<String>,
    /// The simulator device to delete: its identity (UDID), the name of its
    /// directory. Only `--mode owner --rule simulator.devices` accepts it,
    /// with `--include-clear`; the device must be shut down.
    #[arg(long, value_name = "UDID")]
    pub device: Option<String>,
    #[arg(
        long,
        value_name = "UUID",
        help = "The simulator runtime image to delete: its UUID in images.plist. Only --mode owner --rule simulator.runtimes accepts it, with --include-clear; no device of the user may name its runtime"
    )]
    pub runtime: Option<String>,
}

/// The options of the plan of one linked Git worktree.
#[derive(Debug, Args)]
pub struct WorktreeArgs {
    /// The linked Git worktree to move to the Trash: its directory, or its
    /// record `.git/worktrees/NAME` when its directory is absent. Only
    /// `--mode trash --rule git.linked-worktree` accepts it.
    #[arg(long = "worktree", value_name = "PATH")]
    pub path: Option<PathBuf>,
    /// Plan a worktree that has work that exists only in it: changed
    /// tracked files or files that Git does not track. The confirmation
    /// lists each item. Only `--rule git.linked-worktree` accepts it.
    #[arg(long)]
    pub with_work: bool,
}

/// The roots of the rules that search the projects of the user.
#[derive(Debug, Args)]
pub struct ProjectRootArgs {
    /// A search root: an absolute path, or a path relative to the
    /// invocation directory, below the home directory. Repeat it for each
    /// root. It adds to `[cleanup.projects].search_roots`.
    #[arg(long = "root", value_name = "PATH")]
    pub roots: Vec<PathBuf>,
    /// Do not add the project roots that mise records in its
    /// tracked-configs directory.
    #[arg(long)]
    pub no_mise: bool,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("selection").required(true).args(["rule", "all", "suggest_roots", "projects_view"])))]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent command-line flag for each field"
)]
pub struct CleanInspectArgs {
    /// Reviewed cleanup rule with the inspection mode.
    #[arg(long, value_name = "RULE_ID")]
    pub rule: Option<String>,
    /// Inspect each rule of the registry and give one summary row for each
    /// rule. It takes no project option.
    #[arg(long)]
    pub all: bool,
    #[arg(long)]
    pub suggest_roots: bool,
    #[arg(long = "projects")]
    pub projects_view: bool,
    #[command(flatten)]
    pub projects: ProjectRootArgs,
    /// Also show a distinctive directory with no project marker of a
    /// layout that permits it as a unit of its unmarked layout name. Only
    /// `--rule project.dependency-directory` accepts it.
    #[arg(long)]
    pub allow_unmarked: bool,
    /// Also report the large directories in the search roots that Git
    /// ignores and that no layout explains. Only `--rule
    /// project.dependency-directory` accepts it.
    #[arg(long)]
    pub unexplained: bool,
    /// The smallest size of a directory of `--unexplained` (200MiB by
    /// default).
    #[arg(long, value_name = "SIZE", value_parser = byte_size, requires = "unexplained")]
    pub min_size: Option<Bytes>,
}

/// Manual cleanup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CleanMode {
    #[value(help = "Return items from a recorded Trash transfer to their original paths.")]
    Restore,
    /// Move the selected entries to Trash.
    Trash,
    /// Permanently delete the selected entries.
    Permanent,
    /// Permanently remove the candidates of one reviewed rule.
    Evict,
    /// Run the fixed command of the producer of one reviewed rule on its
    /// measured scope.
    Owner,
}

#[derive(Debug, Args)]
pub struct PlanRef {
    /// Identifier of a prepared plan.
    #[arg(long, value_name = "PLAN_ID")]
    pub plan: String,
}

#[derive(Debug, Args)]
pub struct CleanApplyArgs {
    #[command(flatten)]
    pub plan: PlanRef,
    /// The digest of the plan that was shown for the approval. A stored
    /// plan with a different digest is refused, and nothing changes.
    #[arg(long, value_name = "DIGEST")]
    pub digest: Option<String>,
    /// The modes that this request permits, for example `evict,trash`. A
    /// stored plan of a different mode is refused, and nothing changes.
    #[arg(long, value_enum, value_name = "MODE", value_delimiter = ',')]
    pub only_modes: Vec<CleanMode>,
    /// Permit only an agent as the executor. With no agent that holds the
    /// coordinator lock, the request is refused, and this process does
    /// not execute the plan.
    #[arg(long)]
    pub require_agent: bool,
    /// The request is that of a coding agent, as `svalnir mcp` gives it. A
    /// `trash` or `permanent` plan is then refused when a target is in a
    /// location that holds credentials or application data, or holds a Git
    /// repository, and nothing changes.
    #[arg(long)]
    pub coding_agent: bool,
    /// The name that the coding agent declares about itself, which
    /// `svalnir mcp` takes from the MCP `initialize` request. A label for
    /// the history, not an identity: no check reads it.
    #[arg(long, hide = true, requires = "coding_agent", value_name = "NAME")]
    pub client_name: Option<String>,
    /// Confirm the plan of a linked Git worktree that has work. Such a plan
    /// is refused without it, also with `--yes`. A request of a coding agent
    /// never has it: `--coding-agent` and `--with-work` are a usage error.
    #[arg(long, conflicts_with = "coding_agent")]
    pub with_work: bool,
    #[command(flatten)]
    pub apply: ApplyOptions,
}

/// Options of a command that applies a plan.
#[derive(Debug, Args)]
pub struct ApplyOptions {
    /// Approve the plan without a prompt. Exclusions and stale-plan checks stay in effect.
    #[arg(long)]
    pub yes: bool,
    /// Return the admitted operation reference and do not wait for completion.
    #[arg(long)]
    pub no_wait: bool,
}

#[derive(Debug, Subcommand)]
pub enum MemoryCommand {
    /// Show pressure, memory composition, and growth signals.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum SwapCommand {
    /// Show global swap usage and recent activity.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum AppsCommand {
    /// Make the manual Trash plan of one application and of its selected
    /// data. `svalnir clean apply --plan PLAN_ID` applies it.
    Uninstall(AppsUninstallArgs),
    #[command(
        about = "List the installed applications with the size of each bundle and of its data. Read-only."
    )]
    Storage,
    #[command(
        about = "List the Library entries whose names have the form of a bundle identifier that no installed application claims and that did not change in 30 days. Read-only."
    )]
    Orphans,
}

/// The arguments of `apps uninstall`.
#[derive(Debug, Args)]
pub struct AppsUninstallArgs {
    /// The application: the path of its bundle, or its bundle identifier.
    pub app: String,
    /// A data entry to select in addition to the default selection. A
    /// `name_only` entry needs it.
    #[arg(long = "entry", value_name = "PATH")]
    pub entries: Vec<PathBuf>,
    /// A default data entry to leave out.
    #[arg(long = "without", value_name = "PATH")]
    pub without: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ProcessesCommand {
    /// Rank applications or processes by a selected metric.
    Top(ProcessesTopArgs),
    /// Explain a target and its policy eligibility.
    Show(ProcessesShowArgs),
    /// Request termination of a verified target.
    Stop(ProcessesStopArgs),
    /// List the coding-agent sessions and the processes that they started.
    Sessions(ProcessesSessionsArgs),
}

/// The state of the sessions that `processes sessions` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SessionStateFilter {
    /// Sessions whose agent exited: the leftovers.
    Closed,
    /// Sessions whose agent is alive.
    Open,
    /// Processes whose session is not known.
    Unknown,
    /// Each session.
    All,
}

#[derive(Debug, Args)]
pub struct ProcessesSessionsArgs {
    /// The state of the sessions to list.
    #[arg(long, value_enum, default_value_t = SessionStateFilter::Closed)]
    pub state: SessionStateFilter,
    /// Add the working directory and the listening TCP ports of each
    /// listed process.
    #[arg(long)]
    pub context: bool,
}

#[derive(Debug, Args)]
pub struct ProcessesTopArgs {
    /// Metric that orders the result.
    #[arg(long, value_enum, default_value_t = ProcessSort::Footprint)]
    pub sort: ProcessSort,
    /// Maximum number of entries.
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: Option<u32>,
}

/// Metric that orders `processes top`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProcessSort {
    /// Physical footprint.
    Footprint,
    /// Resident set size.
    Rss,
    /// Recent footprint growth.
    Growth,
    /// CPU usage.
    Cpu,
}

#[derive(Debug, Args)]
pub struct TargetRef {
    /// Identifier of a verified target.
    #[arg(long, value_name = "TARGET_ID")]
    pub target: String,
}

/// Options of `processes show`.
#[derive(Debug, Args)]
pub struct ProcessesShowArgs {
    #[command(flatten)]
    pub target: TargetRef,
    /// Also read the full command line of the process generation now. The
    /// value is shown only; it is not stored or logged.
    #[arg(long)]
    pub command_line: bool,
}

/// What `processes stop` stops: one process generation, the verified
/// members of one application or managed-job instance, or the leftovers of
/// closed coding-agent sessions.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct StopSubject {
    /// Identifier of one process generation, from `svalnir processes top`.
    #[arg(long, value_name = "TARGET_ID")]
    pub target: Option<String>,
    /// Identifier of an application or managed-job instance, from the
    /// `Instance` field of `svalnir processes show`. The plan binds the
    /// processes with a verified membership in the instance (for an
    /// application, its process and its bundle helpers unless
    /// `--include-attributed` is given), and no process only because it has
    /// the same name.
    #[arg(long, value_name = "INSTANCE_ID")]
    pub group: Option<String>,
    /// Identifier of a closed set of coding-agent sessions, the
    /// `session_id` `ses-KIND-closed` of `svalnir processes sessions`. The
    /// plan binds each leftover of it, with its session facts.
    #[arg(long, value_name = "SESSION_ID")]
    pub session: Option<String>,
    /// The leftovers of each closed coding-agent session.
    #[arg(long)]
    pub closed_sessions: bool,
    /// End one open coding-agent session by hand: its agent process
    /// generation and its attached processes, the `session_id`
    /// `ses-KIND-PID-START` of `svalnir processes sessions`.
    #[arg(long, value_name = "SESSION_ID")]
    pub end_session: Option<String>,
}

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent command-line flag for each field"
)]
pub struct ProcessesStopArgs {
    #[command(flatten)]
    pub subject: StopSubject,
    /// Time that the target has to exit after the graceful request.
    #[arg(long, value_name = "DURATION", value_parser = positive_duration)]
    pub grace: Option<Duration>,
    /// Force termination immediately. Hard protections stay in effect.
    #[arg(long, conflicts_with = "force_after_timeout")]
    pub force: bool,
    /// Force termination if the target is still present after the grace period.
    #[arg(long)]
    pub force_after_timeout: bool,
    /// With `--end-session`: end a session whose record does not say
    /// `idle`. Its work in progress is lost.
    #[arg(long, requires = "end_session")]
    pub allow_busy: bool,
    /// With `--group` of an application: also bind each process that
    /// macOS attributes to the application from outside its bundle, for
    /// example a build daemon, a development server, or a coding agent that
    /// a terminal of the application started. With no option the plan
    /// binds the application process and its bundle helpers only, and the
    /// question names each attributed process that it leaves out.
    #[arg(
        long,
        requires = "group",
        conflicts_with_all = ["target", "session", "closed_sessions", "end_session"]
    )]
    pub include_attributed: bool,
    #[command(flatten)]
    pub apply: ApplyOptions,
}

#[derive(Debug, Subcommand)]
pub enum OperationsCommand {
    /// Show the recorded state of an operation.
    Show(OperationRef),
    /// Wait for the result of an operation.
    Wait(OperationRef),
    /// Stop the later steps of an operation.
    Cancel(OperationRef),
    /// Accept that the outcome of an operation stays unknown, and release its leases.
    Acknowledge(OperationRef),
}

#[derive(Debug, Args)]
pub struct OperationRef {
    /// Identifier of an admitted operation.
    #[arg(long, value_name = "OPERATION_ID")]
    pub operation: String,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Register the user-session agent in observation mode.
    Install(AgentServiceArgs),
    /// Show the state of the agent.
    Status,
    /// Suspend new automatic interventions.
    Pause(AgentPauseArgs),
    /// Resume automatic interventions.
    Resume,
    /// Remove the registered services of Svalnir.
    Uninstall(AgentServiceArgs),
}

/// Options of `uninstall`.
#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Approve the removal of the registered parts without a prompt. It
    /// does not approve the removal of the state directory.
    #[arg(long)]
    pub yes: bool,
    /// Also remove the state directory and the log directory, after a
    /// second question on a terminal. The operation journal is then lost.
    #[arg(long)]
    pub remove_state: bool,
}

/// Options of a command that changes the registered services of the host.
#[derive(Debug, Args)]
pub struct AgentServiceArgs {
    /// Approve the change of the registered services without a prompt.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct AgentPauseArgs {
    /// Time after which the pause ends.
    #[arg(long = "for", value_name = "DURATION", value_parser = positive_duration)]
    pub duration: Option<Duration>,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List the standing policies.
    List,
    /// Show one policy.
    Show(PolicyRef),
    /// Print the rule declarations of the registry of this build.
    Rules,
    /// Enable a policy and record the accepted action classes.
    Enable(PolicyEnableArgs),
    /// Disable a policy.
    Disable(PolicyRef),
    /// Explain which targets are eligible at the current snapshot.
    Simulate(PolicySimulateArgs),
    /// Authorize a new budget generation for an incident.
    Rearm(PolicyRearmArgs),
}

/// A standing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyName {
    DiskGuard,
    MemoryGuard,
}

#[derive(Debug, Args)]
pub struct PolicyRef {
    /// Name of the policy.
    #[arg(value_enum)]
    pub policy: PolicyName,
}

#[derive(Debug, Args)]
pub struct DiskAcceptances {
    /// Accept permanent eviction of approved regenerable data.
    #[arg(long)]
    pub accept_permanent_eviction: bool,
    #[arg(
        long,
        help = "Also accept permanent eviction on the approved schedule without disk pressure."
    )]
    pub accept_scheduled_eviction: bool,
}

#[derive(Debug, Args)]
pub struct PolicyEnableArgs {
    #[command(flatten)]
    pub policy: PolicyRef,
    #[command(flatten)]
    pub disk: DiskAcceptances,
    /// Accept the request for an exit of eligible applications, with no
    /// force quit.
    #[arg(long)]
    pub accept_application_exit: bool,
    /// Accept force quit of eligible applications. It includes the request
    /// for an exit.
    #[arg(long)]
    pub accept_force_quit: bool,
    /// Policy revision that was reviewed.
    #[arg(long, value_name = "POLICY_REVISION")]
    pub expected_revision: Option<String>,
}

#[derive(Debug, Args)]
pub struct PolicySimulateArgs {
    #[command(flatten)]
    pub policy: PolicyRef,
    #[command(flatten)]
    pub proposal: ProposalOption,
}

#[derive(Debug, Args)]
pub struct PolicyRearmArgs {
    #[command(flatten)]
    pub policy: PolicyRef,
    /// Identifier of the incident.
    #[arg(long, value_name = "INCIDENT_ID")]
    pub incident: String,
    /// Current budget generation of the incident.
    #[arg(long, value_name = "GENERATION")]
    pub generation: String,
}

/// Selection of a configuration file as a proposal.
#[derive(Debug, Args)]
pub struct ProposalOption {
    /// Configuration file to use as a proposal. This option does not activate the file.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate a configuration proposal.
    Validate(ProposalOption),
    /// Show configuration values.
    Show(ConfigShowArgs),
    /// Activate a validated configuration revision.
    Apply(ConfigApplyArgs),
    /// List, add, or remove the path exclusions of the configuration in
    /// effect.
    Exclusions {
        #[command(subcommand)]
        command: ExclusionsCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum ExclusionsCommand {
    /// List the path exclusions with their scope and size. This command
    /// changes no file.
    List(ExclusionListArgs),
    /// Add a path exclusion: a new configuration revision with the path.
    Add(ExclusionChangeArgs),
    /// Remove a path exclusion that the user added. A default protection
    /// of a personal folder cannot be removed.
    Remove(ExclusionChangeArgs),
}

#[derive(Debug, Args)]
pub struct ExclusionListArgs {
    /// Do not measure the size of each path.
    #[arg(long)]
    pub no_size: bool,
}

#[derive(Debug, Args)]
pub struct ExclusionChangeArgs {
    /// The path, in the grammar of the configuration: absolute, or below
    /// the home directory with `~/`.
    #[arg(value_name = "PATH")]
    pub path: String,
    /// The list: `all` (`[protections].excluded_paths`, manual and
    /// automatic actions) or `automatic` (`[disk_guard.exclusions].paths`).
    #[arg(long, value_enum, default_value_t = ExclusionScopeArg::All)]
    pub scope: ExclusionScopeArg,
}

/// The list of a path exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExclusionScopeArg {
    /// Manual and automatic actions.
    All,
    /// Automatic disk-guard work.
    Automatic,
}

#[derive(Debug, Args)]
pub struct ConfigShowArgs {
    /// Show the resolved values with their provenance.
    #[arg(long)]
    pub effective: bool,
}

#[derive(Debug, Args)]
pub struct ConfigApplyArgs {
    /// Configuration file to activate.
    #[arg(long, value_name = "PATH")]
    pub config: PathBuf,
    /// Policy revision that the proposal replaces.
    #[arg(long, value_name = "POLICY_REVISION")]
    pub expected_revision: String,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct HistoryArgs {
    /// Delete history records.
    #[command(subcommand)]
    pub command: Option<HistoryCommand>,
    /// Maximum number of records.
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..))]
    pub limit: Option<u32>,
    /// Only the operations whose apply request came from a client of this
    /// role. The filter applies before the limit.
    #[arg(long, value_enum, value_name = "ROLE")]
    pub origin: Option<OriginArg>,
    #[arg(long, conflicts_with_all = ["limit", "origin"])]
    pub totals: bool,
}

/// A subcommand of `history`.
#[derive(Debug, Subcommand)]
pub enum HistoryCommand {
    /// Delete the settled operation records and the metric samples before
    /// a time. The command prints the count first and asks for approval.
    Prune(HistoryPruneArgs),
}

#[derive(Debug, Args)]
pub struct HistoryPruneArgs {
    /// An RFC 3339 UTC time, or a duration before now (for example `30d`).
    #[arg(long, value_name = "TIME")]
    pub before: String,
    /// Approve the deletion with no question.
    #[arg(long)]
    pub yes: bool,
}

/// The client role of the request that admitted an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum OriginArg {
    /// The command-line client.
    Cli,
    /// The GPUI client.
    Gui,
    /// The agent, for automatic work.
    Agent,
    /// A coding agent (`clean apply --coding-agent`, as `svalnir mcp`
    /// gives it).
    CodingAgent,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Print a redacted problem report: the versions, the capability
    /// summary, and the agent state, with the home directory as `~` and the
    /// account name and the host name as placeholders. Svalnir sends
    /// nothing; review the text before you share it.
    #[arg(long)]
    pub report: bool,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell that reads the script.
    #[arg(value_enum)]
    pub shell: Shell,
}
