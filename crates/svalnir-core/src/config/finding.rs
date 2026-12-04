use std::fmt;

use serde::Serialize;

use super::check::CheckId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FindingCode {
    Syntax,
    DocumentTooLarge,
    TooManyFindings,
    UnsupportedSchemaVersion,
    UnknownKey,
    MissingKey,
    WrongType,
    InvalidSize,
    InvalidDuration,
    NotPositive,
    OutOfRange,
    UnknownValue,
    InvalidIdentifier,
    DuplicateIdentifier,
    InvalidPath,
    TooManyEntries,
    ProtectionDisabled,
    ThresholdOrder,
    LimitOrder,
    TimingOrder,
    EmptySelection,
}

impl FindingCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::DocumentTooLarge => "document_too_large",
            Self::TooManyFindings => "too_many_findings",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::UnknownKey => "unknown_key",
            Self::MissingKey => "missing_key",
            Self::WrongType => "wrong_type",
            Self::InvalidSize => "invalid_size",
            Self::InvalidDuration => "invalid_duration",
            Self::NotPositive => "not_positive",
            Self::OutOfRange => "out_of_range",
            Self::UnknownValue => "unknown_value",
            Self::InvalidIdentifier => "invalid_identifier",
            Self::DuplicateIdentifier => "duplicate_identifier",
            Self::InvalidPath => "invalid_path",
            Self::TooManyEntries => "too_many_entries",
            Self::ProtectionDisabled => "protection_disabled",
            Self::ThresholdOrder => "threshold_order",
            Self::LimitOrder => "limit_order",
            Self::TimingOrder => "timing_order",
            Self::EmptySelection => "empty_selection",
        }
    }

    pub const fn check(self) -> Option<CheckId> {
        Some(match self {
            Self::TooManyFindings => return None,
            Self::Syntax | Self::DocumentTooLarge => CheckId::Syntax,
            Self::ThresholdOrder | Self::LimitOrder | Self::TimingOrder | Self::EmptySelection => {
                CheckId::Relationships
            }
            Self::UnsupportedSchemaVersion
            | Self::UnknownKey
            | Self::MissingKey
            | Self::WrongType
            | Self::InvalidSize
            | Self::InvalidDuration
            | Self::NotPositive
            | Self::OutOfRange
            | Self::UnknownValue
            | Self::InvalidIdentifier
            | Self::DuplicateIdentifier
            | Self::InvalidPath
            | Self::TooManyEntries
            | Self::ProtectionDisabled => CheckId::Schema,
        })
    }
}

impl fmt::Display for FindingCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Location {
    pub line: u32,
    pub column: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: FindingCode,
    pub path: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(formatter, "{} [{}]", self.message, self.code)
        } else {
            write!(formatter, "{}: {} [{}]", self.path, self.message, self.code)
        }
    }
}
