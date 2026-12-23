use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::encoding::{unsigned_quantity, wire_enum};
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{
    ApplicationInstanceId, BootId, IdError, MembershipSnapshotId, ProcessGenerationId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the process ID is not a positive integer")]
pub struct PidError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i32", into = "i32")]
pub struct Pid(i32);

impl Pid {
    pub const fn new(value: i32) -> Result<Self, PidError> {
        if value <= 0 {
            return Err(PidError);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> i32 {
        self.0
    }
}

impl TryFrom<i32> for Pid {
    type Error = PidError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Pid> for i32 {
    fn from(pid: Pid) -> Self {
        pid.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Uid(u32);

impl Uid {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

unsigned_quantity! {
    ProcessStartTime
}

impl ProcessStartTime {
    #[must_use]
    pub const fn from_timeval(seconds: u64, microseconds: u32) -> Option<Self> {
        if microseconds >= 1_000_000 {
            return None;
        }
        let Some(whole) = seconds.checked_mul(1_000_000) else {
            return None;
        };
        match whole.checked_add(microseconds as u64) {
            Some(value) => Some(Self::new(value)),
            None => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExecutableIdentity {
    pub path: LosslessPath,
    pub file: Option<FileObjectEvidence>,
    pub code_signature: Option<CodeSignatureEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CodeSignatureEvidence {
    pub signing_identifier: String,
    pub team_identifier: Option<String>,
}

wire_enum! {
    AttributionMethod {
        LaunchServices => "launch_services",
        ResponsibleProcess => "responsible_process",
        LaunchdJob => "launchd_job",
    }
}

pub fn individual_membership(
    generation: &ProcessGenerationId,
) -> Result<MembershipSnapshotId, IdError> {
    MembershipSnapshotId::new(format!("ms-{generation}-1"))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProcessAssociation {
    Application {
        instance_id: ApplicationInstanceId,
        bundle_identifier: String,
        attribution: AttributionMethod,
    },
    ManagedJob {
        instance_id: ApplicationInstanceId,
        label: String,
        attribution: AttributionMethod,
    },
    Unattributed,
    #[serde(other)]
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedMembership<'a> {
    Application {
        instance_id: &'a ApplicationInstanceId,
        bundle_identifier: &'a str,
    },
    ManagedJob {
        instance_id: &'a ApplicationInstanceId,
        label: &'a str,
    },
}

impl ProcessAssociation {
    pub fn verified_membership(&self) -> Option<VerifiedMembership<'_>> {
        match self {
            Self::Application {
                instance_id,
                bundle_identifier,
                attribution:
                    AttributionMethod::LaunchServices | AttributionMethod::ResponsibleProcess,
            } => Some(VerifiedMembership::Application {
                instance_id,
                bundle_identifier,
            }),
            Self::ManagedJob {
                instance_id,
                label,
                attribution: AttributionMethod::LaunchdJob,
            } => Some(VerifiedMembership::ManagedJob { instance_id, label }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub generation_id: ProcessGenerationId,
    pub pid: Pid,
    pub start_time: ProcessStartTime,
    pub uid: Uid,
    pub boot_id: BootId,
    pub executable: Option<ExecutableIdentity>,
    pub association: ProcessAssociation,
}

impl ProcessIdentity {
    pub fn has_same_evidence(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.start_time == other.start_time
            && self.uid == other.uid
            && self.boot_id == other.boot_id
            && self.executable == other.executable
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        AttributionMethod, CodeSignatureEvidence, ExecutableIdentity, Pid, PidError,
        ProcessAssociation, ProcessIdentity, ProcessStartTime, Uid,
    };
    use crate::file::{DeviceNumber, FileObjectEvidence, InodeNumber, LosslessPath};
    use crate::id::{ApplicationInstanceId, BootId, ProcessGenerationId};

    fn example() -> ProcessIdentity {
        ProcessIdentity {
            generation_id: ProcessGenerationId::new("proc_example").unwrap(),
            pid: Pid::new(4242).unwrap(),
            start_time: ProcessStartTime::from_timeval(1_794_830_400, 250_000).unwrap(),
            uid: Uid::new(501),
            boot_id: BootId::new("boot_example").unwrap(),
            executable: Some(ExecutableIdentity {
                path: LosslessPath::from_bytes("/Applications/Example.app/Contents/MacOS/Example")
                    .unwrap(),
                file: Some(FileObjectEvidence {
                    device: DeviceNumber::new(16_777_234),
                    inode: InodeNumber::new(991),
                }),
                code_signature: Some(CodeSignatureEvidence {
                    signing_identifier: "com.example.Example".to_owned(),
                    team_identifier: Some("ABCDE12345".to_owned()),
                }),
            }),
            association: ProcessAssociation::Application {
                instance_id: ApplicationInstanceId::new("app_example").unwrap(),
                bundle_identifier: "com.example.Example".to_owned(),
                attribution: AttributionMethod::LaunchServices,
            },
        }
    }

    #[test]
    fn a_process_identity_round_trips() {
        let identity: ProcessIdentity = example();
        let value: Value = serde_json::to_value(&identity).unwrap();
        assert_eq!(
            value,
            json!({
                "generation_id": "proc_example",
                "pid": 4242,
                "start_time": "1794830400250000",
                "uid": 501,
                "boot_id": "boot_example",
                "executable": {
                    "path": {
                        "encoding": "utf8",
                        "value": "/Applications/Example.app/Contents/MacOS/Example"
                    },
                    "file": { "device": 16_777_234, "inode": "991" },
                    "code_signature": {
                        "signing_identifier": "com.example.Example",
                        "team_identifier": "ABCDE12345"
                    }
                },
                "association": {
                    "kind": "application",
                    "instance_id": "app_example",
                    "bundle_identifier": "com.example.Example",
                    "attribution": "launch_services"
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<ProcessIdentity>(value).unwrap(),
            identity
        );
    }

    #[test]
    fn a_reused_pid_is_a_different_process() {
        let first: ProcessIdentity = example();
        let mut restarted: ProcessIdentity = example();
        restarted.start_time = ProcessStartTime::from_timeval(1_794_830_460, 0).unwrap();
        assert!(!first.has_same_evidence(&restarted));

        let mut other_owner: ProcessIdentity = example();
        other_owner.uid = Uid::new(0);
        assert!(!first.has_same_evidence(&other_owner));

        let mut other_boot: ProcessIdentity = example();
        other_boot.boot_id = BootId::new("boot_later").unwrap();
        assert!(!first.has_same_evidence(&other_boot));

        let mut relabeled: ProcessIdentity = example();
        relabeled.generation_id = ProcessGenerationId::new("proc_other").unwrap();
        relabeled.association = ProcessAssociation::Unattributed;
        assert!(first.has_same_evidence(&relabeled));
    }

    #[test]
    fn a_pid_is_positive() {
        assert_eq!(Pid::new(0), Err(PidError));
        assert_eq!(Pid::new(-1), Err(PidError));
        assert!(serde_json::from_str::<Pid>("0").is_err());
        assert!(serde_json::from_str::<Pid>("-7").is_err());
        assert!(serde_json::from_str::<Pid>("\"7\"").is_err());
        assert_eq!(serde_json::from_str::<Pid>("7").unwrap().get(), 7);
    }

    #[test]
    fn a_start_time_is_checked() {
        assert_eq!(ProcessStartTime::from_timeval(1, 1_000_000), None);
        assert_eq!(ProcessStartTime::from_timeval(u64::MAX, 0), None);
        assert_eq!(
            ProcessStartTime::from_timeval(2, 5),
            Some(ProcessStartTime::new(2_000_005))
        );
    }

    #[test]
    fn each_association_round_trips() {
        let job = ProcessAssociation::ManagedJob {
            instance_id: ApplicationInstanceId::new("job_example").unwrap(),
            label: "com.example.agent".to_owned(),
            attribution: AttributionMethod::LaunchdJob,
        };
        let value: Value = serde_json::to_value(&job).unwrap();
        assert_eq!(
            value,
            json!({
                "kind": "managed_job",
                "instance_id": "job_example",
                "label": "com.example.agent",
                "attribution": "launchd_job"
            })
        );
        assert_eq!(
            serde_json::from_value::<ProcessAssociation>(value).unwrap(),
            job
        );
        assert_eq!(
            serde_json::to_value(ProcessAssociation::Unattributed).unwrap(),
            json!({ "kind": "unattributed" })
        );
    }

    #[test]
    fn an_unknown_attribution_method_stays_unrecognized() {
        let association: ProcessAssociation = serde_json::from_value(json!({
            "kind": "application",
            "instance_id": "app_example",
            "bundle_identifier": "com.example.Example",
            "attribution": "parent_process"
        }))
        .unwrap();
        let ProcessAssociation::Application { attribution, .. } = association else {
            panic!("the association is not an application");
        };
        assert!(!attribution.is_recognized());
        assert_eq!(attribution.as_str(), "parent_process");
    }

    #[test]
    fn membership_needs_a_known_and_matching_attribution_method() {
        let decode = |kind: &str, name_field: &str, attribution: &str| -> ProcessAssociation {
            serde_json::from_value(json!({
                "kind": kind,
                "instance_id": "instance_example",
                name_field: "com.example.Example",
                "attribution": attribution
            }))
            .unwrap()
        };
        let application =
            |attribution: &str| decode("application", "bundle_identifier", attribution);
        let job = |attribution: &str| decode("managed_job", "label", attribution);

        assert!(
            application("launch_services")
                .verified_membership()
                .is_some()
        );
        assert!(
            application("responsible_process")
                .verified_membership()
                .is_some()
        );
        assert!(job("launchd_job").verified_membership().is_some());
        assert_eq!(application("parent_process").verified_membership(), None);
        assert_eq!(application("launchd_job").verified_membership(), None);
        assert_eq!(job("launch_services").verified_membership(), None);
        assert_eq!(ProcessAssociation::Unattributed.verified_membership(), None);
        assert_eq!(ProcessAssociation::Unrecognized.verified_membership(), None);
    }

    #[test]
    fn a_changed_code_signature_is_different_evidence() {
        let first: ProcessIdentity = example();
        let mut resigned: ProcessIdentity = example();
        if let Some(executable) = resigned.executable.as_mut() {
            executable.code_signature = None;
        }
        assert!(!first.has_same_evidence(&resigned));
    }

    #[test]
    fn an_unknown_association_kind_is_not_unattributed() {
        let association: ProcessAssociation =
            serde_json::from_value(json!({ "kind": "extension_host", "owner": "app_example" }))
                .unwrap();
        assert_eq!(association, ProcessAssociation::Unrecognized);
        assert_ne!(association, ProcessAssociation::Unattributed);
    }
}
