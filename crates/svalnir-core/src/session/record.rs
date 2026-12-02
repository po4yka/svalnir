//! The session record of a coding agent: the session ID, the working
//! directory, and the status that the agent keeps for one agent process
//! generation.
//!
//! Owning specification: `docs/RESOURCE_MODEL.md` section 11, "Session
//! record". The record belongs to another tool, and its form can change. The
//! parser accepts the one form of [`RecordForm`] and gives
//! [`RecordUnavailable::Malformed`] for each other form. A record is
//! evidence only when its process ID and its start time are those of the
//! agent process generation; else it is [`RecordUnavailable::Stale`].
//!
//! The parser keeps the four fields of [`SessionRecord`] and no other field
//! of the file. The status text is shown to a person on the host only.

use serde::Serialize;

use super::ProcessKey;
use crate::file::LosslessPath;
use crate::time::WallTime;

/// The largest record file that a source reads, in bytes. A larger file is
/// [`RecordUnavailable::TooLarge`].
pub const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// The longest session ID, in bytes.
const MAX_SESSION_ID_BYTES: usize = 128;

/// The longest status text, in bytes.
const MAX_STATUS_BYTES: usize = 64;

/// The longest working directory, in bytes.
const MAX_DIRECTORY_BYTES: usize = 4096;

/// The form of a session record that the parser accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordForm {
    /// One JSON object for each agent process generation, in the file
    /// `PID.json` of the folder of the source, with the fields `pid`,
    /// `procStart` (the start time of the process in UTC, in the form
    /// `Tue Dec  1 16:33:19 2026`), `sessionId`, `cwd`, and the optional
    /// `status` and `statusUpdatedAt` (milliseconds since the Unix epoch).
    /// Seen with Claude Code on 2026-12-02; the form is not documented.
    ClaudeCodeV1,
}

/// Where an agent keeps its session records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordSource {
    /// The folder of the records, as names below the home directory. The
    /// source follows no link in these names.
    pub folder: &'static [&'static str],
    /// The form of each record.
    pub form: RecordForm,
}

/// The status of a session in its record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "text", rename_all = "snake_case")]
pub enum SessionStatus {
    /// The agent works on a request.
    Busy,
    /// The agent waits for the user.
    Idle,
    /// Another text, as the record has it.
    Other(String),
    /// The record has no status.
    Absent,
}

impl SessionStatus {
    /// The text of the status for a person.
    pub fn text(&self) -> &str {
        match self {
            Self::Busy => "busy",
            Self::Idle => "idle",
            Self::Other(text) => text,
            Self::Absent => "no status",
        }
    }
}

/// The session record of one agent process generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionRecord {
    /// The session ID that the agent gives.
    pub session_id: String,
    /// The working directory of the session.
    pub working_directory: LosslessPath,
    /// The status.
    pub status: SessionStatus,
    /// When the status was set, when the record has it.
    pub status_since: Option<WallTime>,
}

/// Why a record is not evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum RecordUnavailable {
    /// The record is of another process generation: its process ID or its
    /// start time is not that of the agent.
    #[error("the record is of another process generation")]
    Stale,
    /// The record is not in the form that the parser accepts.
    #[error("the record is not in a known form")]
    Malformed,
    /// The file is larger than [`MAX_RECORD_BYTES`].
    #[error("the record file is too large")]
    TooLarge,
    /// A name of the path is a link, or the file is not a regular file.
    #[error("the record path is a link or not a regular file")]
    NotRegularFile,
    /// The file is of another user.
    #[error("the record file is of another user")]
    OtherOwner,
    /// The file or its folder could not be read.
    #[error("the record cannot be read")]
    ReadFailed,
    /// The home directory is not known.
    #[error("the home directory is not known")]
    HomeUnknown,
}

impl RecordUnavailable {
    /// The stable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::NotRegularFile => "not_regular_file",
            Self::OtherOwner => "other_owner",
            Self::ReadFailed => "read_failed",
            Self::HomeUnknown => "home_unknown",
        }
    }
}

/// The reading of the session record of one agent process generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RecordReading {
    /// The table has no record source for the kind.
    NoSource,
    /// The folder of the source has no record of the process ID.
    Absent,
    /// A record of this process generation.
    Present {
        /// The record.
        record: SessionRecord,
    },
    /// A file is there, and it is not evidence.
    Unavailable {
        /// The reason.
        reason: RecordUnavailable,
    },
}

impl RecordReading {
    /// The record, when the reading has one.
    pub const fn record(&self) -> Option<&SessionRecord> {
        match self {
            Self::Present { record } => Some(record),
            _ => None,
        }
    }
}

/// The project name of a working directory: its last component, as a
/// display label. `None` for the root directory.
pub fn project_name(directory: &LosslessPath) -> Option<String> {
    let last: &[u8] = directory
        .as_bytes()
        .split(|byte| *byte == b'/')
        .rev()
        .find(|part| !part.is_empty())?;
    LosslessPath::from_bytes(last.to_vec())
        .ok()
        .map(|name| name.display_label())
}

/// Parses the bytes of a record file of `form` for the agent process
/// generation `agent`.
///
/// # Errors
///
/// Returns [`RecordUnavailable::TooLarge`] for more than
/// [`MAX_RECORD_BYTES`] bytes, [`RecordUnavailable::Malformed`] for each
/// other form, and [`RecordUnavailable::Stale`] for a record of another
/// process generation.
pub fn parse_record(
    form: RecordForm,
    bytes: &[u8],
    agent: ProcessKey,
) -> Result<SessionRecord, RecordUnavailable> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD_BYTES {
        return Err(RecordUnavailable::TooLarge);
    }
    match form {
        RecordForm::ClaudeCodeV1 => parse_claude_code_v1(bytes, agent),
    }
}

fn parse_claude_code_v1(
    bytes: &[u8],
    agent: ProcessKey,
) -> Result<SessionRecord, RecordUnavailable> {
    use serde_json::{Map, Value};
    let value: Value = serde_json::from_slice(bytes).map_err(|_| RecordUnavailable::Malformed)?;
    let object: &Map<String, Value> = value.as_object().ok_or(RecordUnavailable::Malformed)?;
    let pid: i64 = object
        .get("pid")
        .and_then(Value::as_i64)
        .ok_or(RecordUnavailable::Malformed)?;
    let started: i64 = object
        .get("procStart")
        .and_then(Value::as_str)
        .and_then(parse_process_start)
        .ok_or(RecordUnavailable::Malformed)?;
    let session_id: &str = object
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|text| valid_session_id(text))
        .ok_or(RecordUnavailable::Malformed)?;
    let directory: &str = object
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|text| text.starts_with('/') && text.len() <= MAX_DIRECTORY_BYTES)
        .ok_or(RecordUnavailable::Malformed)?;
    let working_directory: LosslessPath = LosslessPath::from_bytes(directory.as_bytes().to_vec())
        .map_err(|_| RecordUnavailable::Malformed)?;
    let status: SessionStatus = match object.get("status") {
        None | Some(Value::Null) => SessionStatus::Absent,
        Some(Value::String(text)) if valid_status(text) => match text.as_str() {
            "busy" => SessionStatus::Busy,
            "idle" => SessionStatus::Idle,
            _ => SessionStatus::Other(text.clone()),
        },
        Some(_) => return Err(RecordUnavailable::Malformed),
    };
    let status_since: Option<WallTime> = match status {
        SessionStatus::Absent => None,
        _ => object
            .get("statusUpdatedAt")
            .and_then(Value::as_i64)
            .and_then(wall_time_of_millis),
    };
    // The identity: the process ID and the start time, to the second, as
    // the record has it.
    let agent_seconds: i64 = i64::try_from(agent.start_time.get() / 1_000_000).unwrap_or(-1);
    if pid != i64::from(agent.pid.get()) || started != agent_seconds {
        return Err(RecordUnavailable::Stale);
    }
    Ok(SessionRecord {
        session_id: session_id.to_owned(),
        working_directory,
        status,
        status_since,
    })
}

fn valid_session_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SESSION_ID_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_status(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_STATUS_BYTES
        && text.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | ' ')
        })
}

fn wall_time_of_millis(millis: i64) -> Option<WallTime> {
    let seconds: i64 = millis.div_euclid(1000);
    let nanos: u32 = u32::try_from(millis.rem_euclid(1000) * 1_000_000).ok()?;
    WallTime::from_unix(seconds, nanos).ok()
}

/// The seconds since the Unix epoch of a start time in the form
/// `Tue Dec  1 16:33:19 2026`, in UTC. `None` for each other form.
fn parse_process_start(text: &str) -> Option<i64> {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = text.split_ascii_whitespace().collect();
    let [weekday, month, day, clock, year] = parts.as_slice() else {
        return None;
    };
    let digits = |part: &str, most: usize| {
        (!part.is_empty() && part.len() <= most && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<i64>().ok())
            .flatten()
    };
    let weekday: usize = WEEKDAYS.iter().position(|name| name == weekday)?;
    let month: i64 = i64::try_from(MONTHS.iter().position(|name| name == month)?).ok()? + 1;
    let day: i64 = digits(day, 2)?;
    let year: i64 = digits(year, 4)?;
    let mut fields = clock.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    let (hour, minute, second) = (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days: i64 = days_from_civil(year, month, day);
    // The day must exist (for example no 31 February), and the weekday must
    // be that of the date.
    if civil_from_days(days) != (year, month, day)
        || usize::try_from((days + 4).rem_euclid(7)).ok()? != weekday
    {
        return None;
    }
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// The days since 1970-01-01 of a date of the proleptic Gregorian calendar.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year: i64 = if month <= 2 { year - 1 } else { year };
    let era: i64 = year.div_euclid(400);
    let year_of_era: i64 = year - era * 400;
    let month_index: i64 = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year: i64 = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era: i64 = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The date of a count of days since 1970-01-01.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days: i64 = days + 719_468;
    let era: i64 = days.div_euclid(146_097);
    let day_of_era: i64 = days - era * 146_097;
    let year_of_era: i64 =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year: i64 = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index: i64 = (5 * day_of_year + 2) / 153;
    let day: i64 = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month: i64 = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year: i64 = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

#[cfg(test)]
pub(super) fn parse_process_start_for_test(text: &str) -> Option<i64> {
    parse_process_start(text)
}
