use serde::Serialize;

use super::ProcessKey;
use crate::file::LosslessPath;
use crate::time::WallTime;

pub const MAX_RECORD_BYTES: u64 = 64 * 1024;

const MAX_SESSION_ID_BYTES: usize = 128;

const MAX_STATUS_BYTES: usize = 64;

const MAX_DIRECTORY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordForm {
    ClaudeCodeV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordSource {
    pub folder: &'static [&'static str],
    pub form: RecordForm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "text", rename_all = "snake_case")]
pub enum SessionStatus {
    Busy,
    Idle,
    Other(String),
    Absent,
}

impl SessionStatus {
    pub fn text(&self) -> &str {
        match self {
            Self::Busy => "busy",
            Self::Idle => "idle",
            Self::Other(text) => text,
            Self::Absent => "no status",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub working_directory: LosslessPath,
    pub status: SessionStatus,
    pub status_since: Option<WallTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum RecordUnavailable {
    #[error("the record is of another process generation")]
    Stale,
    #[error("the record is not in a known form")]
    Malformed,
    #[error("the record file is too large")]
    TooLarge,
    #[error("the record path is a link or not a regular file")]
    NotRegularFile,
    #[error("the record file is of another user")]
    OtherOwner,
    #[error("the record cannot be read")]
    ReadFailed,
    #[error("the home directory is not known")]
    HomeUnknown,
}

impl RecordUnavailable {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RecordReading {
    NoSource,
    Absent,
    Present { record: SessionRecord },
    Unavailable { reason: RecordUnavailable },
}

impl RecordReading {
    pub const fn record(&self) -> Option<&SessionRecord> {
        match self {
            Self::Present { record } => Some(record),
            _ => None,
        }
    }
}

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
    if civil_from_days(days) != (year, month, day)
        || usize::try_from((days + 4).rem_euclid(7)).ok()? != weekday
    {
        return None;
    }
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year: i64 = if month <= 2 { year - 1 } else { year };
    let era: i64 = year.div_euclid(400);
    let year_of_era: i64 = year - era * 400;
    let month_index: i64 = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year: i64 = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era: i64 = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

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
