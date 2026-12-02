//! The list of the local snapshots of a volume, through two fixed system
//! tools (`docs/RESOURCE_MODEL.md` section 7, "Local snapshots").
//!
//! The read is read-only: it runs `/usr/bin/tmutil listlocalsnapshots` and
//! `/usr/sbin/diskutil apfs listSnapshots -plist`, each a root-owned tool
//! with an empty environment, a time limit, and an output bound. It never
//! deletes a snapshot. A snapshot has no size in this reading.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;

use crate::rules::git::{GitFailure, GitOutput, run_bounded};

/// The path of `tmutil`.
pub const TMUTIL: &str = "/usr/bin/tmutil";

/// The path of `diskutil`.
pub const DISKUTIL: &str = "/usr/sbin/diskutil";

/// The time limit of one tool.
pub const TOOL_DEADLINE: Duration = Duration::from_secs(10);

/// The output bound of one tool.
pub const MAX_TOOL_OUTPUT: usize = 256 * 1024;

/// The largest number of snapshots that the list has.
pub const MAX_LISTED_SNAPSHOTS: usize = 256;

/// The statement of the list.
pub const SNAPSHOT_STATEMENT: &str = "A snapshot has no size in this reading. A snapshot can keep the blocks of a removed file; the list does not tell how many.";

/// One of the two tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotTool {
    /// `tmutil listlocalsnapshots MOUNT_POINT`.
    Tmutil,
    /// `diskutil apfs listSnapshots -plist MOUNT_POINT`.
    Diskutil,
}

impl SnapshotTool {
    /// The stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tmutil => "tmutil",
            Self::Diskutil => "diskutil",
        }
    }
}

/// Why a tool gave no list. Each value has a stable name with the name of
/// its tool, for example `tmutil_timeout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolFailure {
    /// The tool is not a regular file that user 0 owns and that the group
    /// and the others cannot write.
    NotTrusted,
    /// The tool did not start, ended with a signal, or its output could
    /// not be read.
    NotStarted,
    /// The tool passed its time limit.
    Timeout,
    /// The tool ended with a status that is not 0.
    Failed,
    /// The output passed its bound.
    OutputTooLong,
    /// The output does not have the expected form.
    OutputNotSupported,
}

impl ToolFailure {
    /// The stable name of the failure of `tool`.
    #[must_use]
    pub const fn name(self, tool: SnapshotTool) -> &'static str {
        match (self, tool) {
            (Self::NotTrusted, _) => "tool_not_trusted",
            (Self::NotStarted, SnapshotTool::Tmutil) => "tmutil_not_started",
            (Self::NotStarted, SnapshotTool::Diskutil) => "diskutil_not_started",
            (Self::Timeout, SnapshotTool::Tmutil) => "tmutil_timeout",
            (Self::Timeout, SnapshotTool::Diskutil) => "diskutil_timeout",
            (Self::Failed, SnapshotTool::Tmutil) => "tmutil_failed",
            (Self::Failed, SnapshotTool::Diskutil) => "diskutil_failed",
            (Self::OutputTooLong, SnapshotTool::Tmutil) => "tmutil_output_too_long",
            (Self::OutputTooLong, SnapshotTool::Diskutil) => "diskutil_output_too_long",
            (Self::OutputNotSupported, SnapshotTool::Tmutil) => "tmutil_output_not_supported",
            (Self::OutputNotSupported, SnapshotTool::Diskutil) => "diskutil_output_not_supported",
        }
    }
}

/// The source of the output of the tools, so that a test gives recorded
/// outputs.
pub trait SnapshotTools {
    /// The standard output of `tool` for the volume mounted at
    /// `mount_point`, or why there is none.
    ///
    /// # Errors
    ///
    /// Returns the failure of the tool.
    fn output(&self, tool: SnapshotTool, mount_point: &Path) -> Result<Vec<u8>, ToolFailure>;
}

/// The tools of the host.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemSnapshotTools;

/// Whether the file at `path` is a regular file that user 0 owns and that
/// the group and the others cannot write. The directory above it must also
/// have user 0 as owner and permit no write by the group or the others.
fn is_trusted(path: &Path) -> bool {
    let trusted = |metadata: &std::fs::Metadata| {
        metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0
    };
    let file = std::fs::symlink_metadata(path);
    let parent = path.parent().map(std::fs::symlink_metadata);
    matches!(&file, Ok(metadata) if metadata.is_file() && trusted(metadata))
        && matches!(&parent, Some(Ok(metadata)) if metadata.is_dir() && trusted(metadata))
}

impl SnapshotTools for SystemSnapshotTools {
    fn output(&self, tool: SnapshotTool, mount_point: &Path) -> Result<Vec<u8>, ToolFailure> {
        let (executable, arguments): (&str, &[&str]) = match tool {
            SnapshotTool::Tmutil => (TMUTIL, &["listlocalsnapshots"]),
            SnapshotTool::Diskutil => (DISKUTIL, &["apfs", "listSnapshots", "-plist"]),
        };
        if !is_trusted(Path::new(executable)) {
            return Err(ToolFailure::NotTrusted);
        }
        let mut command: Command = Command::new(executable);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .args(arguments)
            .arg(mount_point.as_os_str());
        let output: GitOutput = run_bounded(command, MAX_TOOL_OUTPUT, TOOL_DEADLINE).map_err(
            |failure| match failure {
                GitFailure::Timeout => ToolFailure::Timeout,
                _ => ToolFailure::NotStarted,
            },
        )?;
        if output.truncated {
            return Err(ToolFailure::OutputTooLong);
        }
        if output.code != 0 {
            return Err(ToolFailure::Failed);
        }
        Ok(output.stdout)
    }
}

/// The names of the Time Machine snapshots of the output of `tmutil
/// listlocalsnapshots`: each line `com.apple.TimeMachine.DATE.local`. A
/// header line (`Snapshots for disk /:`) and an empty line are skipped.
///
/// # Errors
///
/// Returns [`ToolFailure::OutputNotSupported`] for an output that is not
/// UTF-8 or that has another line.
pub fn parse_tmutil(output: &[u8]) -> Result<Vec<String>, ToolFailure> {
    let text: &str = std::str::from_utf8(output).map_err(|_| ToolFailure::OutputNotSupported)?;
    let mut names: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || (line.starts_with("Snapshots for ") && line.ends_with(':')) {
            continue;
        }
        if time_machine_date(line).is_none() {
            return Err(ToolFailure::OutputNotSupported);
        }
        names.push(line.to_owned());
    }
    Ok(names)
}

/// The date of a Time Machine snapshot name, as written:
/// `com.apple.TimeMachine.YYYY-MM-DD-HHMMSS.local` gives
/// `YYYY-MM-DD-HHMMSS`. `None` for another name.
#[must_use]
pub fn time_machine_date(name: &str) -> Option<&str> {
    let date: &str = name
        .strip_prefix("com.apple.TimeMachine.")?
        .strip_suffix(".local")?;
    let form: bool = date.len() == 17
        && date.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 | 10 => byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    form.then_some(date)
}

/// Decodes the five predefined XML entities of a plist string.
fn decode_entities(text: &str) -> Option<String> {
    let mut decoded: String = String::with_capacity(text.len());
    let mut rest: &str = text;
    while let Some(index) = rest.find('&') {
        decoded.push_str(&rest[..index]);
        let after: &str = &rest[index..];
        let (entity, character) = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .into_iter()
        .find(|(entity, _)| after.starts_with(entity))?;
        decoded.push(character);
        rest = &after[entity.len()..];
    }
    decoded.push_str(rest);
    Some(decoded)
}

/// The snapshot names of the property list of `diskutil apfs
/// listSnapshots -plist`: the string after each `<key>SnapshotName</key>`.
/// A list with no `Snapshots` key is not supported; an empty array is a
/// list of no snapshot.
///
/// # Errors
///
/// Returns [`ToolFailure::OutputNotSupported`] for an output that is not a
/// property list of that form.
pub fn parse_diskutil(output: &[u8]) -> Result<Vec<String>, ToolFailure> {
    const KEY: &str = "<key>SnapshotName</key>";
    let text: &str = std::str::from_utf8(output).map_err(|_| ToolFailure::OutputNotSupported)?;
    if !text.contains("<plist") || !text.contains("<key>Snapshots</key>") {
        return Err(ToolFailure::OutputNotSupported);
    }
    let mut names: Vec<String> = Vec::new();
    let mut rest: &str = text;
    while let Some(index) = rest.find(KEY) {
        let after: &str = rest[index + KEY.len()..].trim_start();
        let value: &str = after
            .strip_prefix("<string>")
            .ok_or(ToolFailure::OutputNotSupported)?;
        let end: usize = value
            .find("</string>")
            .ok_or(ToolFailure::OutputNotSupported)?;
        let name: String = decode_entities(&value[..end]).ok_or(ToolFailure::OutputNotSupported)?;
        if name.is_empty() || name.contains(['\n', '\0']) {
            return Err(ToolFailure::OutputNotSupported);
        }
        names.push(name);
        rest = &value[end..];
    }
    Ok(names)
}

/// One local snapshot of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalSnapshot {
    /// The name of the snapshot.
    pub name: String,
    /// The date of a Time Machine name, as written (local time,
    /// `YYYY-MM-DD-HHMMSS`). `None` for another name.
    pub date: Option<String>,
    /// The tools that listed the snapshot.
    pub listed_by: Vec<SnapshotTool>,
}

/// The result of one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolResult {
    /// The tool.
    pub tool: SnapshotTool,
    /// `listed`, or the stable name of the failure.
    pub result: &'static str,
}

/// The list of the local snapshots of one volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotList {
    /// The snapshots, in the sequence of their names, to
    /// [`MAX_LISTED_SNAPSHOTS`].
    pub entries: Vec<LocalSnapshot>,
    /// The number of snapshots that are not in `entries`.
    pub entries_omitted: usize,
    /// The result of each tool.
    pub tools: Vec<ToolResult>,
    /// [`SNAPSHOT_STATEMENT`].
    pub statement: &'static str,
}

/// The count of the local snapshots of a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCount {
    /// Each snapshot of the volume: `diskutil` gave a list.
    All(usize),
    /// Only the Time Machine snapshots: only `tmutil` gave a list.
    TimeMachineOnly(usize),
    /// No tool gave a list. The name is the failure of `tmutil`.
    Unavailable(&'static str),
}

/// The reading of the local snapshots of one volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotReading {
    /// The count.
    pub count: SnapshotCount,
    /// The list.
    pub list: SnapshotList,
}

/// Reads the local snapshots of the volume mounted at `mount_point` with
/// `tools`: the names that the two lists give together. A list that a tool
/// does not give is not a list of no snapshot.
#[must_use]
pub fn read_snapshots(tools: &dyn SnapshotTools, mount_point: &Path) -> SnapshotReading {
    let mut snapshots: BTreeMap<String, Vec<SnapshotTool>> = BTreeMap::new();
    let mut results: Vec<ToolResult> = Vec::new();
    let mut listed: BTreeMap<SnapshotTool, bool> = BTreeMap::new();
    let mut tmutil_failure: &'static str = "tmutil_not_started";
    for tool in [SnapshotTool::Tmutil, SnapshotTool::Diskutil] {
        let parsed = tools
            .output(tool, mount_point)
            .and_then(|output| match tool {
                SnapshotTool::Tmutil => parse_tmutil(&output),
                SnapshotTool::Diskutil => parse_diskutil(&output),
            });
        match parsed {
            Ok(names) => {
                for name in names {
                    let entry = snapshots.entry(name).or_default();
                    if !entry.contains(&tool) {
                        entry.push(tool);
                    }
                }
                listed.insert(tool, true);
                results.push(ToolResult {
                    tool,
                    result: "listed",
                });
            }
            Err(failure) => {
                if tool == SnapshotTool::Tmutil {
                    tmutil_failure = failure.name(tool);
                }
                results.push(ToolResult {
                    tool,
                    result: failure.name(tool),
                });
            }
        }
    }
    let total: usize = snapshots.len();
    let count: SnapshotCount = match (
        listed.contains_key(&SnapshotTool::Diskutil),
        listed.contains_key(&SnapshotTool::Tmutil),
    ) {
        (true, _) => SnapshotCount::All(total),
        (false, true) => SnapshotCount::TimeMachineOnly(total),
        (false, false) => SnapshotCount::Unavailable(tmutil_failure),
    };
    let entries: Vec<LocalSnapshot> = snapshots
        .into_iter()
        .take(MAX_LISTED_SNAPSHOTS)
        .map(|(name, listed_by)| LocalSnapshot {
            date: time_machine_date(&name).map(str::to_owned),
            name,
            listed_by,
        })
        .collect();
    SnapshotReading {
        count,
        list: SnapshotList {
            entries_omitted: total.saturating_sub(MAX_LISTED_SNAPSHOTS),
            entries,
            tools: results,
            statement: SNAPSHOT_STATEMENT,
        },
    }
}

/// A source with no tool, for a caller that reads no snapshot: each tool
/// gives [`ToolFailure::NotStarted`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSnapshotTools;

impl SnapshotTools for NoSnapshotTools {
    fn output(&self, _tool: SnapshotTool, _mount_point: &Path) -> Result<Vec<u8>, ToolFailure> {
        Err(ToolFailure::NotStarted)
    }
}
