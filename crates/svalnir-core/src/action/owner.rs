use serde::{Deserialize, Serialize};

use super::budget::WorkCharge;
use super::plan::{ExecutorRole, PlanError};
use crate::digest::ContentDigest;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{MountId, RootId, TargetId, VolumeId};
use crate::process::Uid;
use crate::quantity::{ByteDelta, Bytes, EntryCount, Nanoseconds};
use crate::rule::RuleRef;
use crate::time::WallTime;

pub const MAX_OWNER_ARGUMENTS: usize = 32;

pub const MAX_OWNER_ENVIRONMENT: usize = 16;

pub const MAX_OWNER_TEXT_BYTES: usize = 1024;

pub const MAX_OWNER_DEADLINE: Nanoseconds = Nanoseconds::new(3_600_000_000_000);

pub const GROUP_OR_OTHER_WRITE: u32 = 0o022;

const ROOT_UID: u32 = 0;

pub const SYSTEM_SCOPE_ROOT: &str = "/Library/Developer/CoreSimulator";

pub const SYSTEM_SCOPE_MEASURED_CHILD: &str = "Images";

pub const MAX_SELECTION_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolEstimateSource {
    SimctlRuntimeList,
    ContainerBuildCacheReport,
    ContainerImageReport,
}

impl ToolEstimateSource {
    pub const fn is_report(self) -> bool {
        matches!(
            self,
            Self::ContainerBuildCacheReport | Self::ContainerImageReport
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEstimate {
    pub source: ToolEstimateSource,
    pub bytes: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEstimateEffect {
    pub target_id: TargetId,
    pub estimate: ToolEstimate,
}

pub fn scope_owner_agrees(root: &LosslessPath, root_owner: Uid, principal: Uid) -> bool {
    root_owner == principal
        || (root_owner.get() == ROOT_UID && root.as_bytes() == SYSTEM_SCOPE_ROOT.as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerOperationKind {
    Prune,
    Clear,
}

impl OwnerOperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prune => "prune",
            Self::Clear => "clear",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerOperationBound {
    WithinScope,
    Unbounded,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableBinding {
    pub path: LosslessPath,
    pub object: FileObjectEvidence,
    pub owner: Uid,
    pub mode: u32,
    pub size: Bytes,
    pub changed_at: FileTimestamp,
    pub modified_at: FileTimestamp,
    pub digest: ContentDigest,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterBinding {
    pub executable: ExecutableBinding,
    pub arguments: Vec<String>,
}

pub const DENIED_ENVIRONMENT_NAMES: [&str; 5] =
    ["NODE_OPTIONS", "BASH_ENV", "ENV", "RUBYOPT", "PERL5OPT"];

pub const DENIED_ENVIRONMENT_PREFIXES: [&str; 3] = ["DYLD_", "LD_", "PYTHON"];

pub fn is_denied_environment(name: &str) -> bool {
    DENIED_ENVIRONMENT_NAMES.contains(&name)
        || DENIED_ENVIRONMENT_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentEntry {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeMeasurement {
    pub allocated_bytes: Bytes,
    pub private_allocated_bytes: Option<Bytes>,
    pub entries: EntryCount,
    pub complete: bool,
    pub measured_at: Option<WallTime>,
}

impl ScopeMeasurement {
    pub fn charge(&self) -> Option<WorkCharge> {
        let items: u64 = self.entries.get().checked_add(1)?;
        Some(WorkCharge::new(
            self.allocated_bytes,
            EntryCount::new(items),
        ))
    }

    pub fn fits_in(&self, charge: &WorkCharge) -> bool {
        self.charge().is_some_and(|own| own.fits_in(charge))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerOperationBinding {
    pub root_id: RootId,
    pub root_path: LosslessPath,
    pub root_object: FileObjectEvidence,
    pub volume_id: VolumeId,
    pub mount_id: MountId,
    pub owner: Uid,
    pub root_owner: Uid,
    pub selection: Option<String>,
    pub tool_estimate: Option<ToolEstimate>,
    pub rule: RuleRef,
    pub layout: String,
    pub operation: OwnerOperationKind,
    pub clear_opt_in: bool,
    pub bound: OwnerOperationBound,
    pub executable: ExecutableBinding,
    pub interpreter: Option<InterpreterBinding>,
    pub arguments: Vec<String>,
    pub environment: Vec<EnvironmentEntry>,
    pub working_directory: LosslessPath,
    pub command_deadline: Nanoseconds,
    pub measured: ScopeMeasurement,
    pub charge: WorkCharge,
    pub expected_effect: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ScopeAllocationWire")]
pub struct ScopeAllocationEffect {
    target_id: TargetId,
    before: ScopeMeasurement,
    after: Option<ScopeMeasurement>,
    delta: Option<ByteDelta>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeAllocationWire {
    target_id: TargetId,
    before: ScopeMeasurement,
    after: Option<ScopeMeasurement>,
    delta: Option<ByteDelta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the change of the scope is not the difference of the two measurements")]
pub struct ScopeAllocationError;

impl TryFrom<ScopeAllocationWire> for ScopeAllocationEffect {
    type Error = ScopeAllocationError;

    fn try_from(wire: ScopeAllocationWire) -> Result<Self, Self::Error> {
        let effect = Self::new(wire.target_id, wire.before, wire.after);
        if effect.delta == wire.delta {
            Ok(effect)
        } else {
            Err(ScopeAllocationError)
        }
    }
}

impl ScopeAllocationEffect {
    pub fn new(
        target_id: TargetId,
        before: ScopeMeasurement,
        after: Option<ScopeMeasurement>,
    ) -> Self {
        let delta: Option<ByteDelta> = after.and_then(|after| {
            if !before.complete || !after.complete {
                return None;
            }
            let earlier: Bytes = before.private_allocated_bytes?;
            let later: Bytes = after.private_allocated_bytes?;
            Some(later.delta_from(earlier))
        });
        Self {
            target_id,
            before,
            after,
            delta,
        }
    }

    pub fn target_id(&self) -> &TargetId {
        &self.target_id
    }

    pub fn before(&self) -> &ScopeMeasurement {
        &self.before
    }

    pub fn after(&self) -> Option<&ScopeMeasurement> {
        self.after.as_ref()
    }

    pub fn delta(&self) -> Option<ByteDelta> {
        self.delta
    }
}

fn is_bounded_text(text: &str) -> bool {
    text.len() <= MAX_OWNER_TEXT_BYTES && !text.contains('\0')
}

pub fn is_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_agrees: bool = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase() || byte == b'_');
    first_agrees
        && name.len() <= MAX_OWNER_TEXT_BYTES
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(super) fn is_absolute_path(path: &LosslessPath) -> bool {
    let Some(relative) = path.as_bytes().strip_prefix(b"/") else {
        return false;
    };
    !relative.is_empty()
        && relative
            .split(|byte| *byte == b'/')
            .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

pub fn executable_is_trusted(executable: &ExecutableBinding, principal: Uid) -> bool {
    let owner_agrees: bool = executable.owner.get() == ROOT_UID || executable.owner == principal;
    owner_agrees && executable.mode & GROUP_OR_OTHER_WRITE == 0
}

pub(super) fn check_owner_binding(
    binding: &OwnerOperationBinding,
    principal: Uid,
    executor: &ExecutorRole,
    automatic: bool,
    execution_deadline: Nanoseconds,
) -> Result<(), PlanError> {
    if !executor.is_recognized() {
        return Err(PlanError::Unrecognized);
    }
    let is_clear: bool = matches!(binding.operation, OwnerOperationKind::Clear);
    if binding.clear_opt_in != is_clear {
        return Err(PlanError::Binding);
    }
    if automatic && (is_clear || !matches!(binding.bound, OwnerOperationBound::WithinScope)) {
        return Err(PlanError::Trigger);
    }
    let selection_agrees: bool = binding
        .selection
        .as_ref()
        .is_none_or(|selection| !selection.is_empty() && selection.len() <= MAX_SELECTION_BYTES);
    let paths_agree: bool = selection_agrees
        && scope_owner_agrees(&binding.root_path, binding.root_owner, principal)
        && is_absolute_path(&binding.root_path)
        && is_absolute_path(&binding.working_directory)
        && is_absolute_path(&binding.executable.path);
    let executor_agrees: bool =
        matches!(executor, ExecutorRole::User) && binding.owner == principal;
    let mut names: Vec<&str> = binding
        .environment
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    let texts_agree: bool = binding.arguments.len() <= MAX_OWNER_ARGUMENTS
        && binding
            .arguments
            .iter()
            .all(|argument| is_bounded_text(argument))
        && binding.environment.len() <= MAX_OWNER_ENVIRONMENT
        && names.len() == binding.environment.len()
        && binding.environment.iter().all(|entry| {
            is_environment_name(&entry.name)
                && !is_denied_environment(&entry.name)
                && is_bounded_text(&entry.value)
        })
        && !binding.layout.is_empty()
        && is_bounded_text(&binding.layout)
        && !binding.expected_effect.is_empty()
        && is_bounded_text(&binding.expected_effect)
        && binding
            .executable
            .signature
            .as_ref()
            .is_none_or(|signature| is_bounded_text(signature));
    let deadline_agrees: bool = binding.command_deadline > Nanoseconds::ZERO
        && binding.command_deadline <= MAX_OWNER_DEADLINE
        && binding.command_deadline <= execution_deadline;
    let charge_agrees: bool =
        binding.charge.items != EntryCount::ZERO && binding.measured.fits_in(&binding.charge);
    if paths_agree
        && executor_agrees
        && texts_agree
        && deadline_agrees
        && charge_agrees
        && executable_is_trusted(&binding.executable, principal)
        && binding.interpreter.as_ref().is_none_or(|interpreter| {
            is_absolute_path(&interpreter.executable.path)
                && executable_is_trusted(&interpreter.executable, principal)
                && interpreter.executable.signature.is_none()
                && interpreter.arguments.len() <= 1
                && interpreter
                    .arguments
                    .iter()
                    .all(|argument| is_bounded_text(argument))
        })
    {
        Ok(())
    } else {
        Err(PlanError::Binding)
    }
}
