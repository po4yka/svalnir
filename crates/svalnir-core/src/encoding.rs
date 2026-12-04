use std::fmt;

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum QuantityError {
    #[error("the quantity is empty")]
    Empty,
    #[error("the quantity is not a canonical base-10 integer")]
    NonCanonical,
    #[error("the quantity is out of range")]
    OutOfRange,
}

pub(crate) fn parse_canonical_u64(text: &str) -> Result<u64, QuantityError> {
    check_canonical_digits(text)?;
    text.parse().map_err(|_| QuantityError::OutOfRange)
}

pub(crate) fn parse_canonical_i128(text: &str) -> Result<i128, QuantityError> {
    let digits: &str = match text.strip_prefix('-') {
        Some("0" | "") => return Err(QuantityError::NonCanonical),
        Some(rest) => rest,
        None => text,
    };
    check_canonical_digits(digits)?;
    text.parse().map_err(|_| QuantityError::OutOfRange)
}

fn check_canonical_digits(digits: &str) -> Result<(), QuantityError> {
    if digits.is_empty() {
        return Err(QuantityError::Empty);
    }
    let has_leading_zero: bool = digits.len() > 1 && digits.starts_with('0');
    if has_leading_zero || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QuantityError::NonCanonical);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnrecognizedText(String);

impl UnrecognizedText {
    pub(crate) fn new(text: &str) -> Self {
        Self(text.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnrecognizedText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

macro_rules! unsigned_quantity {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(u64);

        impl $name {
            pub const ZERO: Self = Self(0);
            pub const MAX: Self = Self(u64::MAX);

            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl From<$name> for u64 {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                ::std::fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::encoding::QuantityError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                $crate::encoding::parse_canonical_u64(text).map(Self)
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(&self.0)
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text: String = ::serde::Deserialize::deserialize(deserializer)?;
                text.parse().map_err(::serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use unsigned_quantity;

macro_rules! checked_arithmetic {
    ($name:ident) => {
        impl $name {
            #[must_use]
            pub const fn checked_add(self, other: Self) -> Option<Self> {
                match self.0.checked_add(other.0) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }

            #[must_use]
            pub const fn checked_sub(self, other: Self) -> Option<Self> {
                match self.0.checked_sub(other.0) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }
        }
    };
}
pub(crate) use checked_arithmetic;

macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident => $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
            Unrecognized($crate::encoding::UnrecognizedText),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Unrecognized(text) => text.as_str(),
                }
            }

            pub fn from_wire(text: &str) -> Self {
                match text {
                    $($text => Self::$variant,)+
                    other => Self::Unrecognized($crate::encoding::UnrecognizedText::new(other)),
                }
            }

            pub fn is_recognized(&self) -> bool {
                !matches!(self, Self::Unrecognized(_))
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text: String = ::serde::Deserialize::deserialize(deserializer)?;
                Ok(Self::from_wire(&text))
            }
        }
    };
}
pub(crate) use wire_enum;

#[cfg(test)]
mod tests {
    use super::{QuantityError, parse_canonical_i128, parse_canonical_u64};

    #[test]
    fn unsigned_text_is_canonical_and_in_range() {
        assert_eq!(parse_canonical_u64("0"), Ok(0));
        assert_eq!(parse_canonical_u64("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_canonical_u64(""), Err(QuantityError::Empty));
        for text in [
            "00", "01", "+1", "-1", "1 ", " 1", "1_000", "1,000", "1e3", "1.0", "0x10", "١",
        ] {
            assert_eq!(
                parse_canonical_u64(text),
                Err(QuantityError::NonCanonical),
                "{text}"
            );
        }
        assert_eq!(
            parse_canonical_u64("18446744073709551616"),
            Err(QuantityError::OutOfRange)
        );
    }

    #[test]
    fn signed_text_has_a_minus_only_on_a_nonzero_value() {
        assert_eq!(parse_canonical_i128("0"), Ok(0));
        assert_eq!(parse_canonical_i128("-1"), Ok(-1));
        assert_eq!(parse_canonical_i128("42"), Ok(42));
        assert_eq!(parse_canonical_i128("-0"), Err(QuantityError::NonCanonical));
        assert_eq!(
            parse_canonical_i128("-01"),
            Err(QuantityError::NonCanonical)
        );
        assert_eq!(parse_canonical_i128("+1"), Err(QuantityError::NonCanonical));
        assert_eq!(
            parse_canonical_i128("--1"),
            Err(QuantityError::NonCanonical)
        );
        assert_eq!(parse_canonical_i128("-"), Err(QuantityError::NonCanonical));
        assert_eq!(
            parse_canonical_i128("999999999999999999999999999999999999999999"),
            Err(QuantityError::OutOfRange)
        );
    }
}
