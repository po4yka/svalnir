use thiserror::Error;

pub const MAX_ID_LENGTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IdError {
    #[error("the identity is empty")]
    Empty,
    #[error("the identity is longer than 128 bytes")]
    TooLong,
    #[error("the identity has a character other than a letter, a digit, `.`, `_`, `:`, or `-`")]
    InvalidCharacter,
}

fn validate(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > MAX_ID_LENGTH {
        return Err(IdError::TooLong);
    }
    let is_permitted =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-');
    if !text.bytes().all(is_permitted) {
        return Err(IdError::InvalidCharacter);
    }
    Ok(())
}

macro_rules! opaque_id {
    ($($(#[$meta:meta])* $name:ident;)+) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name(String);

            impl $name {
                pub fn new(text: impl Into<String>) -> Result<Self, IdError> {
                    let text: String = text.into();
                    validate(&text)?;
                    Ok(Self(text))
                }

                pub fn as_str(&self) -> &str {
                    &self.0
                }
            }

            impl ::std::fmt::Display for $name {
                fn fmt(&self, formatter: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                    formatter.write_str(&self.0)
                }
            }

            impl ::std::str::FromStr for $name {
                type Err = IdError;

                fn from_str(text: &str) -> Result<Self, Self::Err> {
                    Self::new(text)
                }
            }

            impl AsRef<str> for $name {
                fn as_ref(&self) -> &str {
                    &self.0
                }
            }

            impl ::serde::Serialize for $name {
                fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    serializer.serialize_str(&self.0)
                }
            }

            impl<'de> ::serde::Deserialize<'de> for $name {
                fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    let text: String = ::serde::Deserialize::deserialize(deserializer)?;
                    Self::new(text).map_err(::serde::de::Error::custom)
                }
            }
        )+
    };
}

opaque_id! {
    ScanId;
    DuplicateResultId;
    PlanId;
    OperationId;
    StepId;
    TargetId;
    RequestId;
    PolicyRevisionId;
    RuleId;
    RuleRevisionId;
    IncidentId;
    DecisionId;
    ExecutorEpochId;
    ActionGrantId;
    PrivilegeGrantId;
    LeaseId;
    RootId;
    SessionId;

    IdentityId;
    SampleId;
    ClockDomainId;
    BootId;
    CollectorEpochId;
    WorkerId;
    AdapterId;

    VolumeId;
    MountId;
    CapacityDomainId;
    ProcessGenerationId;
    ApplicationInstanceId;
    MembershipSnapshotId;
}

impl RequestId {
    pub fn from_client_parts(unix_nanoseconds: u128, process_id: u32) -> Self {
        Self(format!("request_{unix_nanoseconds:x}_{process_id:x}"))
    }
}

impl From<ScanId> for IdentityId {
    fn from(id: ScanId) -> Self {
        Self(id.0)
    }
}

impl From<VolumeId> for IdentityId {
    fn from(id: VolumeId) -> Self {
        Self(id.0)
    }
}

impl From<CapacityDomainId> for IdentityId {
    fn from(id: CapacityDomainId) -> Self {
        Self(id.0)
    }
}

impl From<ProcessGenerationId> for IdentityId {
    fn from(id: ProcessGenerationId) -> Self {
        Self(id.0)
    }
}

impl From<MembershipSnapshotId> for IdentityId {
    fn from(id: MembershipSnapshotId) -> Self {
        Self(id.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{IdError, IdentityId, MAX_ID_LENGTH, PlanId, RequestId, ScanId, VolumeId};

    #[test]
    fn an_identity_round_trips_as_a_string() {
        let id = ScanId::new("scan_01HZX:a-b.c").unwrap();
        let json: String = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"scan_01HZX:a-b.c\"");
        assert_eq!(serde_json::from_str::<ScanId>(&json).unwrap(), id);
        assert_eq!(id.to_string(), "scan_01HZX:a-b.c");
    }

    #[test]
    fn an_identity_outside_the_grammar_is_rejected() {
        assert_eq!(PlanId::new(""), Err(IdError::Empty));
        assert_eq!(
            PlanId::new("a".repeat(MAX_ID_LENGTH + 1)),
            Err(IdError::TooLong)
        );
        assert!(PlanId::new("a".repeat(MAX_ID_LENGTH)).is_ok());
        for text in [
            "plan 1",
            "plan/1",
            "plan\n",
            "plan\u{0}",
            "plán",
            "../x",
            "a\"b",
        ] {
            assert_eq!(PlanId::new(text), Err(IdError::InvalidCharacter), "{text}");
        }
        assert!(serde_json::from_str::<PlanId>("\"\"").is_err());
        assert!(serde_json::from_str::<PlanId>("\"plan 1\"").is_err());
        assert!(serde_json::from_str::<PlanId>("7").is_err());
        assert!(serde_json::from_str::<PlanId>("null").is_err());
    }

    #[test]
    fn a_generated_request_identity_is_valid() {
        let id = RequestId::from_client_parts(u128::MAX, u32::MAX);
        assert_eq!(RequestId::new(id.as_str()), Ok(id.clone()));
        assert_eq!(
            RequestId::from_client_parts(255, 16).as_str(),
            "request_ff_10"
        );
    }

    #[test]
    fn a_scope_identity_keeps_the_text_of_the_typed_identity() {
        let volume = VolumeId::new("vol_example").unwrap();
        assert_eq!(IdentityId::from(volume).as_str(), "vol_example");
    }
}
