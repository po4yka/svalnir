use serde::Serialize;

use super::control::ProtectionFact;
use crate::action::TriggerClass;
use crate::process::{Pid, ProcessAssociation, ProcessIdentity, ProcessStartTime, Uid};
use crate::session::SessionFacts;

pub const SYSTEM_DIRECTORIES: [&str; 5] =
    ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"];

pub const LOCAL_DIRECTORY: &str = "/usr/local/";

pub const SESSION_BUNDLE_IDENTIFIERS: [&str; 10] = [
    "com.apple.finder",
    "com.apple.dock",
    "com.apple.loginwindow",
    "com.apple.systemuiserver",
    "com.apple.controlcenter",
    "com.apple.notificationcenterui",
    "com.apple.WindowManager",
    "com.apple.Spotlight",
    "com.apple.SecurityAgent",
    "com.apple.coreservices.uiagent",
];

pub const CONTROL_PLANE_BUNDLE_IDENTIFIER: &str = "dev.po4yka.svalnir";

pub const CONTROL_PLANE_EXECUTABLES: [&str; 4] = [
    "svalnir",
    "svalnir-agent",
    "svalnir-privileged",
    "svalnir-gui",
];

const LAUNCHD_PID: i32 = 1;

const ROOT_UID: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControlPlaneProcess {
    pub pid: Pid,
    pub start_time: ProcessStartTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionContext<'a> {
    pub principal: Uid,
    pub control_plane: Option<&'a [ControlPlaneProcess]>,
}

enum PathClass {
    Protected(HardProtectionEntry),
    NotProtected,
    NotClassified,
}

fn path_class(path: &[u8], limit: Option<LeftoverLimit>) -> PathClass {
    let mut components = path.split(|byte| *byte == b'/');
    if components.next() != Some(b"".as_slice()) {
        return PathClass::NotClassified;
    }
    let mut file_name: Option<&[u8]> = None;
    for component in components {
        if component.is_empty() || component == b"." || component == b".." {
            return PathClass::NotClassified;
        }
        file_name = Some(component);
    }
    let Some(file_name) = file_name else {
        return PathClass::NotClassified;
    };
    let has_prefix = |prefix: &str| {
        path.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    let in_system_directory: bool = SYSTEM_DIRECTORIES
        .iter()
        .any(|directory| has_prefix(directory))
        && !has_prefix(LOCAL_DIRECTORY);
    let is_control_plane: bool = CONTROL_PLANE_EXECUTABLES
        .iter()
        .any(|name| file_name.eq_ignore_ascii_case(name.as_bytes()));
    if in_system_directory && limit.is_none() {
        PathClass::Protected(HardProtectionEntry::SystemLocation)
    } else if is_control_plane {
        PathClass::Protected(HardProtectionEntry::ControlPlaneExecutable)
    } else {
        PathClass::NotProtected
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HardProtectionEntry {
    DifferentOwner,
    RootOwner,
    Launchd,
    SessionApplication,
    ControlPlaneBundle,
    ControlPlaneProcess,
    SystemLocation,
    ControlPlaneExecutable,
}

impl HardProtectionEntry {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DifferentOwner => "different_owner",
            Self::RootOwner => "root_owner",
            Self::Launchd => "launchd",
            Self::SessionApplication => "session_application",
            Self::ControlPlaneBundle => "control_plane_bundle",
            Self::ControlPlaneProcess => "control_plane_process",
            Self::SystemLocation => "system_location",
            Self::ControlPlaneExecutable => "control_plane_executable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionUnknownCause {
    NoMember,
    NoExecutableEvidence,
    PathNotClassified,
    ControlPlaneNotKnown,
}

impl ProtectionUnknownCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoMember => "no_member",
            Self::NoExecutableEvidence => "no_executable_evidence",
            Self::PathNotClassified => "path_not_classified",
            Self::ControlPlaneNotKnown => "control_plane_not_known",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtectionMember {
    pub pid: Pid,
    pub start_time: ProcessStartTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HardProtectionExplanation {
    NotProtected,
    Protected {
        member: ProtectionMember,
        entry: HardProtectionEntry,
    },
    Unknown {
        member: Option<ProtectionMember>,
        cause: ProtectionUnknownCause,
    },
}

impl HardProtectionExplanation {
    pub const fn fact(&self) -> ProtectionFact {
        match self {
            Self::NotProtected => ProtectionFact::NotProtected,
            Self::Protected { .. } => ProtectionFact::Protected,
            Self::Unknown { .. } => ProtectionFact::Unknown,
        }
    }
}

enum ProcessProtection {
    NotProtected,
    Protected(HardProtectionEntry),
    Unknown(ProtectionUnknownCause),
}

fn bundle_entry(association: &ProcessAssociation) -> Option<HardProtectionEntry> {
    let ProcessAssociation::Application {
        bundle_identifier, ..
    } = association
    else {
        return None;
    };
    if SESSION_BUNDLE_IDENTIFIERS
        .iter()
        .any(|protected| bundle_identifier.eq_ignore_ascii_case(protected))
    {
        return Some(HardProtectionEntry::SessionApplication);
    }
    let component_prefix: String = format!("{CONTROL_PLANE_BUNDLE_IDENTIFIER}.");
    let is_control_plane: bool = bundle_identifier
        .eq_ignore_ascii_case(CONTROL_PLANE_BUNDLE_IDENTIFIER)
        || bundle_identifier
            .get(..component_prefix.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&component_prefix));
    is_control_plane.then_some(HardProtectionEntry::ControlPlaneBundle)
}

fn identity_entry(
    process: &ProcessIdentity,
    context: &ProtectionContext<'_>,
) -> Option<HardProtectionEntry> {
    if process.uid != context.principal {
        Some(HardProtectionEntry::DifferentOwner)
    } else if process.uid.get() == ROOT_UID {
        Some(HardProtectionEntry::RootOwner)
    } else if process.pid.get() == LAUNCHD_PID {
        Some(HardProtectionEntry::Launchd)
    } else {
        bundle_entry(&process.association)
    }
}

fn process_protection(
    process: &ProcessIdentity,
    context: &ProtectionContext<'_>,
    limit: Option<LeftoverLimit>,
) -> ProcessProtection {
    if let Some(entry) = identity_entry(process, context) {
        return ProcessProtection::Protected(entry);
    }
    let in_control_plane: Option<bool> = context.control_plane.map(|control_plane| {
        control_plane
            .iter()
            .any(|member| member.pid == process.pid && member.start_time == process.start_time)
    });
    if in_control_plane == Some(true) {
        return ProcessProtection::Protected(HardProtectionEntry::ControlPlaneProcess);
    }
    let Some(executable) = process.executable.as_ref() else {
        return ProcessProtection::Unknown(ProtectionUnknownCause::NoExecutableEvidence);
    };
    match (
        path_class(executable.path.as_bytes(), limit),
        in_control_plane,
    ) {
        (PathClass::Protected(entry), _) => ProcessProtection::Protected(entry),
        (PathClass::NotProtected, Some(false)) => ProcessProtection::NotProtected,
        (PathClass::NotClassified, _) => {
            ProcessProtection::Unknown(ProtectionUnknownCause::PathNotClassified)
        }
        (PathClass::NotProtected, _) => {
            ProcessProtection::Unknown(ProtectionUnknownCause::ControlPlaneNotKnown)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeftoverLimit(());

impl LeftoverLimit {
    pub fn for_target(trigger: &TriggerClass, facts: Option<&SessionFacts>) -> Option<Self> {
        let manual: bool = matches!(trigger, TriggerClass::Manual);
        (manual && facts.is_some_and(SessionFacts::is_leftover)).then_some(Self(()))
    }
}

pub fn explain_process_target_protection(
    process: &ProcessIdentity,
    context: &ProtectionContext<'_>,
    limit: Option<LeftoverLimit>,
) -> HardProtectionExplanation {
    let member: ProtectionMember = ProtectionMember {
        pid: process.pid,
        start_time: process.start_time,
    };
    match process_protection(process, context, limit) {
        ProcessProtection::Protected(entry) => {
            HardProtectionExplanation::Protected { member, entry }
        }
        ProcessProtection::Unknown(cause) => HardProtectionExplanation::Unknown {
            member: Some(member),
            cause,
        },
        ProcessProtection::NotProtected => HardProtectionExplanation::NotProtected,
    }
}

pub fn process_target_protection(
    process: &ProcessIdentity,
    context: &ProtectionContext<'_>,
    limit: Option<LeftoverLimit>,
) -> ProtectionFact {
    explain_process_target_protection(process, context, limit).fact()
}

pub fn explain_hard_protection(
    processes: &[ProcessIdentity],
    context: &ProtectionContext<'_>,
) -> HardProtectionExplanation {
    let mut unknown: Option<HardProtectionExplanation> = None;
    for process in processes {
        let member: ProtectionMember = ProtectionMember {
            pid: process.pid,
            start_time: process.start_time,
        };
        match process_protection(process, context, None) {
            ProcessProtection::Protected(entry) => {
                return HardProtectionExplanation::Protected { member, entry };
            }
            ProcessProtection::Unknown(cause) => {
                unknown.get_or_insert(HardProtectionExplanation::Unknown {
                    member: Some(member),
                    cause,
                });
            }
            ProcessProtection::NotProtected => {}
        }
    }
    if processes.is_empty() {
        return HardProtectionExplanation::Unknown {
            member: None,
            cause: ProtectionUnknownCause::NoMember,
        };
    }
    unknown.unwrap_or(HardProtectionExplanation::NotProtected)
}

pub fn hard_protection(
    processes: &[ProcessIdentity],
    context: &ProtectionContext<'_>,
) -> ProtectionFact {
    explain_hard_protection(processes, context).fact()
}
