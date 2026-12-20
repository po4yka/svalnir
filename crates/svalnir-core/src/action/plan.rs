use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::budget::WorkCharge;
use super::checked::{Check, Checked};
use super::class::{ActionClass, TriggerClass};
use super::client_name::ClientName;
use super::duplicate::DuplicateBinding;
use super::owner::{OwnerOperationBinding, check_owner_binding};
use super::state::PlanState;
use super::uninstall::UninstallBinding;
use super::worktree::{WORKTREE_RULE_ID, WorktreeBinding};
use crate::authority::{AuthorityBinding, Generation, required_option};
use crate::digest::ContentDigest;
use crate::encoding::wire_enum;
use crate::file::{FileObjectEvidence, LosslessPath};
use crate::id::{
    ApplicationInstanceId, BootId, ClockDomainId, DecisionId, IncidentId, MembershipSnapshotId,
    MountId, PlanId, RootId, SessionId, StepId, TargetId, VolumeId,
};
use crate::policy::{
    ApplicationCandidate, EvaluationClock, LeftoverLimit, ProtectionContext, ProtectionFact,
    hard_protection, process_target_protection,
};
use crate::process::{ProcessAssociation, ProcessIdentity, Uid, VerifiedMembership};
use crate::quantity::{EntryCount, Nanoseconds};
use crate::rule::{HardLinkPolicy, RuleRef};
use crate::session::{SessionAttribution, SessionFacts};
use crate::time::{MonotonicNanos, WallTime};

pub const PLAN_SCHEMA_VERSION: u32 = 20;

pub const MAX_ADMITTED_REPOSITORIES: usize = 256;

pub const MAX_PLAN_TARGETS: usize = 4096;

pub const MAX_LEFTOVER_TARGETS: usize = 64;

pub const MAX_APPLICATION_MEMBERS: usize = 1024;

wire_enum! {
    Escalation {
        None => "none",
        ForceAfterGrace => "force_after_grace",
        ImmediateForce => "immediate_force",
    }
}

wire_enum! {
    ClientRole {
        Cli => "cli",
        Gui => "gui",
        Agent => "agent",
        CodingAgent => "coding_agent",
    }
}

wire_enum! {
    ExecutorRole {
        User => "user",
        Helper => "helper",
    }
}

wire_enum! {
    FileObjectType {
        RegularFile => "regular_file",
        Directory => "directory",
        SymbolicLink => "symbolic_link",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "PrincipalRecord")]
pub struct Principal {
    pub uid: Uid,
    pub session: Option<SessionId>,
    pub role: ClientRole,
    pub client_name: Option<ClientName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalRecord {
    uid: Uid,
    session: Option<SessionId>,
    role: ClientRole,
    client_name: Option<ClientName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a client name needs the client role `coding_agent`")]
pub struct ClientNameWithoutRole;

impl Principal {
    #[must_use]
    pub fn same_requester(&self, other: &Self) -> bool {
        self.uid == other.uid && self.session == other.session && self.role == other.role
    }
}

impl TryFrom<PrincipalRecord> for Principal {
    type Error = ClientNameWithoutRole;

    fn try_from(record: PrincipalRecord) -> Result<Self, Self::Error> {
        if record.client_name.is_some() && record.role != ClientRole::CodingAgent {
            return Err(ClientNameWithoutRole);
        }
        Ok(Self {
            uid: record.uid,
            session: record.session,
            role: record.role,
            client_name: record.client_name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    pub class: TriggerClass,
    pub incident_id: Option<IncidentId>,
    pub decision_id: Option<DecisionId>,
    pub budget_generation: Option<Generation>,
}

impl Trigger {
    pub const fn manual() -> Self {
        Self {
            class: TriggerClass::Manual,
            incident_id: None,
            decision_id: None,
            budget_generation: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validity {
    pub clock_domain: ClockDomainId,
    pub boot_id: BootId,
    pub created_at: MonotonicNanos,
    pub expires_at: MonotonicNanos,
    pub created_wall: WallTime,
}

impl Validity {
    pub fn is_expired(&self, clock: &EvaluationClock) -> bool {
        clock.clock_domain != self.clock_domain
            || clock.boot_id != self.boot_id
            || clock.now < self.created_at
            || clock.now >= self.expires_at
    }
}

wire_enum! {
    RepositoryKind {
        Checkout => "checkout",
        BareMirror => "bare_mirror",
        Submodule => "submodule",
        SubmoduleGitFile => "submodule_git_file",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedRepository {
    pub path: LosslessPath,
    pub kind: RepositoryKind,
    pub object: FileObjectEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBinding {
    pub operation: crate::id::OperationId,
    pub source_target: TargetId,
    pub destination: LosslessPath,
    pub parent: FileObjectEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileBinding {
    #[serde(deserialize_with = "required_option::deserialize")]
    pub restore: Option<Box<RestoreBinding>>,
    pub root_id: RootId,
    pub root_path: LosslessPath,
    pub root_object: FileObjectEvidence,
    pub relative_entry: LosslessPath,
    pub volume_id: VolumeId,
    pub mount_id: MountId,
    pub object_type: FileObjectType,
    pub owner: Uid,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub object: Option<FileObjectEvidence>,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub rule: Option<RuleRef>,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub layout: Option<String>,
    pub charge: WorkCharge,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub tree_digest: Option<ContentDigest>,
    pub repositories: Vec<AdmittedRepository>,
    pub hard_links: HardLinkPolicy,
}

fn is_absolute_root(path: &LosslessPath) -> bool {
    let Some(relative) = path.as_bytes().strip_prefix(b"/") else {
        return false;
    };
    !relative.is_empty()
        && relative
            .split(|byte| *byte == b'/')
            .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationBinding {
    pub instance_id: ApplicationInstanceId,
    pub membership: MembershipSnapshotId,
    pub members: Vec<ProcessIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CandidateBindingError {
    #[error("the application has a hard protection")]
    Protected,
    #[error("the hard protection of the application is not known")]
    ProtectionUnknown,
    #[error("the processes are not the verified members of one instance")]
    Membership,
}

impl ApplicationBinding {
    pub fn from_candidate(candidate: &ApplicationCandidate) -> Result<Self, CandidateBindingError> {
        match candidate.hard_protection {
            ProtectionFact::NotProtected => {}
            ProtectionFact::Protected => return Err(CandidateBindingError::Protected),
            ProtectionFact::Unknown => return Err(CandidateBindingError::ProtectionUnknown),
        }
        let mut instance: Option<&ApplicationInstanceId> = None;
        for process in &candidate.processes {
            let Some(
                VerifiedMembership::Application { instance_id, .. }
                | VerifiedMembership::ManagedJob { instance_id, .. },
            ) = process.association.verified_membership()
            else {
                return Err(CandidateBindingError::Membership);
            };
            if instance.is_some_and(|first| first != instance_id) {
                return Err(CandidateBindingError::Membership);
            }
            instance = Some(instance_id);
        }
        let instance_id: ApplicationInstanceId =
            instance.ok_or(CandidateBindingError::Membership)?.clone();
        Ok(Self {
            instance_id,
            membership: candidate.membership_snapshot.clone(),
            members: candidate.processes.clone(),
        })
    }

    pub fn hard_protection(&self, context: &ProtectionContext<'_>) -> ProtectionFact {
        hard_protection(&self.members, context)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessBinding {
    pub process: ProcessIdentity,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub session: Option<SessionFacts>,
}

impl ProcessBinding {
    pub fn hard_protection(
        &self,
        context: &ProtectionContext<'_>,
        trigger: &TriggerClass,
    ) -> ProtectionFact {
        process_target_protection(&self.process, context, self.leftover_limit(trigger))
    }

    pub fn leftover_limit(&self, trigger: &TriggerClass) -> Option<LeftoverLimit> {
        LeftoverLimit::for_target(trigger, self.session.as_ref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetBinding {
    File(FileBinding),
    Application(ApplicationBinding),
    Process(ProcessBinding),
    OwnerOperation(Box<OwnerOperationBinding>),
}

impl TargetBinding {
    pub fn processes(&self) -> Option<&[ProcessIdentity]> {
        match self {
            Self::File(_) | Self::OwnerOperation(_) => None,
            Self::Application(application) => Some(&application.members),
            Self::Process(binding) => Some(std::slice::from_ref(&binding.process)),
        }
    }

    pub fn leftover_limit(&self, trigger: &TriggerClass) -> Option<LeftoverLimit> {
        match self {
            Self::Process(binding) => binding.leftover_limit(trigger),
            Self::File(_) | Self::OwnerOperation(_) | Self::Application(_) => None,
        }
    }

    pub fn root(&self) -> Option<(&RootId, &LosslessPath, &FileObjectEvidence)> {
        match self {
            Self::File(file) => Some((&file.root_id, &file.root_path, &file.root_object)),
            Self::OwnerOperation(owner) => {
                Some((&owner.root_id, &owner.root_path, &owner.root_object))
            }
            Self::Application(_) | Self::Process(_) => None,
        }
    }

    pub fn charge(&self) -> Option<WorkCharge> {
        match self {
            Self::File(file) => Some(file.charge),
            Self::OwnerOperation(owner) => Some(owner.charge),
            Self::Application(_) | Self::Process(_) => None,
        }
    }

    pub fn rule(&self) -> Option<(&RuleRef, &str)> {
        match self {
            Self::File(FileBinding {
                rule: Some(rule),
                layout: Some(layout),
                ..
            }) => Some((rule, layout.as_str())),
            Self::OwnerOperation(owner) => Some((&owner.rule, owner.layout.as_str())),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanTarget {
    pub target_id: TargetId,
    pub binding: TargetBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedStep {
    pub step_id: StepId,
    pub action_class: ActionClass,
    pub target_id: TargetId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanLimits {
    pub work: Option<WorkCharge>,
    pub execution_deadline: Nanoseconds,
    pub grace: Option<Nanoseconds>,
    pub verification_window: Nanoseconds,
    pub escalation: Escalation,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanContent {
    pub schema_version: u32,
    pub plan_id: PlanId,
    pub principal: Principal,
    pub trigger: Trigger,
    pub authority: AuthorityBinding,
    pub executor: ExecutorRole,
    pub targets: Vec<PlanTarget>,
    pub steps: Vec<PlannedStep>,
    pub limits: PlanLimits,
    pub validity: Validity,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub worktree: Option<WorktreeBinding>,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub duplicates: Option<DuplicateBinding>,
    #[serde(deserialize_with = "required_option::deserialize")]
    pub uninstall: Option<UninstallBinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PlanError {
    #[error("the schema version of the plan is not supported")]
    SchemaVersion,
    #[error("the plan has a value that this build does not recognize")]
    Unrecognized,
    #[error("the number of targets or steps is zero or is larger than the limit")]
    Count,
    #[error("two targets or two steps have the same identity or the same object")]
    Duplicate,
    #[error("a step and a target do not refer to each other")]
    StepTarget,
    #[error("the trigger does not agree with the action classes")]
    Trigger,
    #[error("the steps do not agree with each other or with the force strategy")]
    Steps,
    #[error("a target binding does not agree with its step or its evidence")]
    Binding,
    #[error("the limits do not bound the plan")]
    Limits,
    #[error("the validity of the plan is empty")]
    Validity,
    #[error("the grants of the plan do not agree with its trigger or its executor")]
    Authority,
    #[error("the digest is not the digest of the plan content")]
    Digest,
}

pub(super) fn check_trigger_identities(trigger: &Trigger) -> Result<(), PlanError> {
    let identities_agree: bool = match trigger.class {
        TriggerClass::Manual => {
            trigger.incident_id.is_none()
                && trigger.decision_id.is_none()
                && trigger.budget_generation.is_none()
        }
        TriggerClass::Unrecognized(_) => return Err(PlanError::Unrecognized),
        _ => {
            trigger.incident_id.is_some()
                && trigger.decision_id.is_some()
                && trigger.budget_generation.is_some()
        }
    };
    if identities_agree {
        Ok(())
    } else {
        Err(PlanError::Trigger)
    }
}

fn check_admitted_repositories(class: &ActionClass, repositories: &[AdmittedRepository]) -> bool {
    if repositories.is_empty() {
        return true;
    }
    if !matches!(class, ActionClass::EvictRegenerableData)
        || repositories.len() > MAX_ADMITTED_REPOSITORIES
    {
        return false;
    }
    let mut paths: BTreeSet<&[u8]> = BTreeSet::new();
    let canonical: bool = repositories.iter().all(|repository| {
        let bytes: &[u8] = repository.path.as_bytes();
        !bytes.starts_with(b"/")
            && bytes
                .split(|byte| *byte == b'/')
                .all(|part| !part.is_empty() && part != b"." && part != b"..")
            && paths.insert(bytes)
    });
    canonical
        && repositories.iter().all(|repository| {
            let checkouts = repositories
                .iter()
                .filter(|entry| entry.kind == RepositoryKind::Checkout)
                .map(|entry| entry.path.as_bytes());
            submodule_in_checkout(repository, checkouts)
        })
}

fn submodule_in_checkout<'a>(
    repository: &AdmittedRepository,
    mut checkouts: impl Iterator<Item = &'a [u8]>,
) -> bool {
    let path: &[u8] = repository.path.as_bytes();
    let is_marker: bool = path
        .rsplit(|byte| *byte == b'/')
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(b".git"));
    match &repository.kind {
        RepositoryKind::Checkout => is_marker,
        RepositoryKind::BareMirror => true,
        RepositoryKind::Submodule => checkouts.any(|checkout| {
            path.strip_prefix(checkout)
                .and_then(|rest| rest.strip_prefix(b"/modules/"))
                .is_some_and(|name| !name.is_empty())
        }),
        RepositoryKind::SubmoduleGitFile => {
            is_marker
                && checkouts.any(|checkout| {
                    let work_tree: &[u8] = checkout
                        .iter()
                        .rposition(|byte| *byte == b'/')
                        .map_or(&[][..], |end| &checkout[..end]);
                    let below: Option<&[u8]> = if work_tree.is_empty() {
                        Some(path)
                    } else {
                        path.strip_prefix(work_tree)
                            .and_then(|rest| rest.strip_prefix(b"/"))
                    };
                    let inside_git: bool = path
                        .strip_prefix(checkout)
                        .is_some_and(|rest| rest.starts_with(b"/"));
                    below.is_some_and(|rest| rest.contains(&b'/')) && !inside_git
                })
        }
        RepositoryKind::Unrecognized(_) => false,
    }
}

pub(super) fn check_file_binding(
    class: &ActionClass,
    file: &FileBinding,
    principal: Uid,
    executor: &ExecutorRole,
) -> Result<(), PlanError> {
    if !file.object_type.is_recognized() {
        return Err(PlanError::Unrecognized);
    }
    let rule_agrees: bool =
        !matches!(class, ActionClass::EvictRegenerableData) || file.rule.is_some();
    let layout_agrees: bool = match (&file.rule, &file.layout) {
        (Some(_), Some(layout)) => !layout.is_empty(),
        (None, None) => true,
        _ => false,
    };
    let root_agrees: bool = is_absolute_root(&file.root_path);
    let owner_agrees: bool = !matches!(executor, ExecutorRole::User) || file.owner == principal;
    let charge_agrees: bool = file.charge.items != EntryCount::ZERO;
    let repositories_agree: bool = check_admitted_repositories(class, &file.repositories);
    let hard_links_agree: bool = match file.hard_links {
        HardLinkPolicy::Refuse => true,
        HardLinkPolicy::Confined | HardLinkPolicy::Shared => {
            matches!(class, ActionClass::EvictRegenerableData) && file.rule.is_some()
        }
        HardLinkPolicy::Unrecognized(_) => return Err(PlanError::Unrecognized),
    };
    if matches!(class, ActionClass::RestoreFromTrash) != file.restore.is_some()
        || file.restore.as_ref().is_some_and(|restore| {
            !is_absolute_root(&restore.destination)
                || file.rule.is_some()
                || file.object.is_none()
                || !matches!(executor, ExecutorRole::User)
                || !matches!(
                    file.object_type,
                    FileObjectType::Directory | FileObjectType::RegularFile
                )
        })
    {
        return Err(PlanError::Binding);
    }
    let needs_tree = matches!(
        class,
        ActionClass::DeleteSelectedFiles | ActionClass::RestoreFromTrash
    ) || (matches!(class, ActionClass::EvictRegenerableData)
        && file
            .rule
            .as_ref()
            .zip(file.layout.as_deref())
            .is_some_and(|(rule, layout)| rule.requires_eviction_digest(layout)));
    let class_agrees: bool = class.takes_file_target()
        && (file.tree_digest.is_some() == needs_tree
            || (matches!(class, ActionClass::MoveToTrash) && file.rule.is_none()));
    if class_agrees
        && rule_agrees
        && layout_agrees
        && root_agrees
        && owner_agrees
        && charge_agrees
        && repositories_agree
        && hard_links_agree
    {
        Ok(())
    } else {
        Err(PlanError::Binding)
    }
}

pub(super) fn check_application_binding(
    application: &ApplicationBinding,
    principal: Uid,
    executor: &ExecutorRole,
) -> Result<(), PlanError> {
    if !matches!(executor, ExecutorRole::User) {
        return Err(PlanError::Binding);
    }
    let members = &application.members;
    if members.is_empty() || members.len() > MAX_APPLICATION_MEMBERS {
        return Err(PlanError::Count);
    }
    let mut generations: BTreeSet<&str> = BTreeSet::new();
    for member in members {
        if !generations.insert(member.generation_id.as_str()) {
            return Err(PlanError::Duplicate);
        }
        let instance: &ApplicationInstanceId = match member.association.verified_membership() {
            Some(
                VerifiedMembership::Application { instance_id, .. }
                | VerifiedMembership::ManagedJob { instance_id, .. },
            ) => instance_id,
            None => return Err(PlanError::Binding),
        };
        if instance != &application.instance_id || member.uid != principal {
            return Err(PlanError::Binding);
        }
    }
    Ok(())
}

const LAUNCHD_PID: i32 = 1;

const ROOT_UID: u32 = 0;

pub(super) fn check_process_binding(
    binding: &ProcessBinding,
    principal: Uid,
    executor: &ExecutorRole,
    trigger: &TriggerClass,
) -> Result<(), PlanError> {
    let facts_agree: bool = match (trigger, &binding.session) {
        (TriggerClass::Manual, facts) => facts.as_ref().is_none_or(SessionFacts::is_leftover),
        (TriggerClass::GlobalCriticalMemory, Some(facts)) => {
            facts.idle.as_ref().is_some_and(|idle| {
                idle.agent.pid != binding.process.pid
                    && idle.since <= idle.observed_at
                    && facts.markers.of(idle.kind).is_some()
            }) && facts.attribution == SessionAttribution::Attached
                && !facts.leftover
        }
        _ => return Err(PlanError::Trigger),
    };
    if !facts_agree {
        return Err(PlanError::Binding);
    }
    let process: &ProcessIdentity = &binding.process;
    let is_single: bool = matches!(process.association, ProcessAssociation::Unattributed);
    let owner_agrees: bool = process.uid == principal && process.uid.get() != ROOT_UID;
    let is_launchd: bool = process.pid.get() == LAUNCHD_PID;
    if matches!(executor, ExecutorRole::User)
        && is_single
        && owner_agrees
        && !is_launchd
        && process.executable.is_some()
    {
        Ok(())
    } else {
        Err(PlanError::Binding)
    }
}

pub(super) fn step_agrees_with_escalation(
    class: &ActionClass,
    escalation: &Escalation,
    grace: Option<Nanoseconds>,
) -> bool {
    let grace_agrees: bool = if matches!(escalation, Escalation::ForceAfterGrace) {
        grace.is_some_and(|grace| grace > Nanoseconds::ZERO)
    } else {
        grace.is_none()
    };
    let class_agrees: bool = match class {
        ActionClass::RequestApplicationExit => {
            matches!(escalation, Escalation::None | Escalation::ForceAfterGrace)
        }
        ActionClass::ForceApplicationExit => matches!(
            escalation,
            Escalation::ForceAfterGrace | Escalation::ImmediateForce
        ),
        _ => class.is_filesystem() && matches!(escalation, Escalation::None),
    };
    grace_agrees && class_agrees
}

impl PlanContent {
    pub fn target(&self, target_id: &TargetId) -> Option<&PlanTarget> {
        self.targets
            .iter()
            .find(|target| &target.target_id == target_id)
    }

    fn check_roots(&self) -> Result<(), PlanError> {
        type Root<'a> = (&'a LosslessPath, &'a FileObjectEvidence);
        let mut roots: BTreeMap<&RootId, Root<'_>> = BTreeMap::new();
        for target in &self.targets {
            if let Some((root_id, path, object)) = target.binding.root() {
                let first: Root<'_> = *roots.entry(root_id).or_insert((path, object));
                if first != (path, object) {
                    return Err(PlanError::Binding);
                }
            }
        }
        Ok(())
    }

    fn check_distinct_objects(&self) -> Result<(), PlanError> {
        let mut entries: BTreeSet<(&RootId, &[u8])> = BTreeSet::new();
        let mut placed: BTreeSet<(&FileObjectEvidence, &[u8])> = BTreeSet::new();
        let mut instances: BTreeSet<&ApplicationInstanceId> = BTreeSet::new();
        let mut generations: BTreeSet<&str> = BTreeSet::new();
        for target in &self.targets {
            let is_new: bool = match &target.binding {
                TargetBinding::File(file) => {
                    let entry: &[u8] = file.relative_entry.as_bytes();
                    let new_in_root: bool = entries.insert((&file.root_id, entry));
                    let new_in_place: bool = placed.insert((&file.root_object, entry));
                    new_in_root && new_in_place
                }
                TargetBinding::Application(application) => {
                    instances.insert(&application.instance_id)
                        && application
                            .members
                            .iter()
                            .all(|member| generations.insert(member.generation_id.as_str()))
                }
                TargetBinding::Process(binding) => {
                    generations.insert(binding.process.generation_id.as_str())
                }
                TargetBinding::OwnerOperation(owner) => {
                    let new_in_root: bool = entries.insert((&owner.root_id, b""));
                    let new_in_place: bool = placed.insert((&owner.root_object, b""));
                    let no_entry: bool = !self.targets.iter().any(|other| {
                        matches!(&other.binding, TargetBinding::File(file)
                            if file.root_id == owner.root_id || file.root_object == owner.root_object)
                    });
                    new_in_root && new_in_place && no_entry
                }
            };
            if !is_new {
                return Err(PlanError::Duplicate);
            }
        }
        Ok(())
    }

    fn check_trigger(&self) -> Result<(), PlanError> {
        if self
            .steps
            .iter()
            .any(|step| step.action_class == ActionClass::RestoreFromTrash)
            && (!matches!(self.principal.role, ClientRole::Cli | ClientRole::Gui)
                || self
                    .steps
                    .iter()
                    .any(|step| step.action_class != ActionClass::RestoreFromTrash))
        {
            return Err(PlanError::Trigger);
        }
        check_trigger_identities(&self.trigger)?;
        if self.trigger.class.is_automatic() {
            if self.authority.action_grants.is_empty() {
                return Err(PlanError::Authority);
            }
            if !matches!(self.principal.role, ClientRole::Agent) {
                return Err(PlanError::Trigger);
            }
            if self.targets.iter().any(|target| {
                matches!(&target.binding, TargetBinding::File(file) if !file.repositories.is_empty())
            }) {
                return Err(PlanError::Binding);
            }
            if self.targets.iter().any(|target| {
                matches!(&target.binding, TargetBinding::File(file) if file.hard_links == HardLinkPolicy::Shared)
            }) {
                return Err(PlanError::Binding);
            }
        }
        Ok(())
    }

    fn check_target(&self, target: &PlanTarget) -> Result<WorkCharge, PlanError> {
        let classes: Vec<&ActionClass> = self
            .steps
            .iter()
            .filter(|step| step.target_id == target.target_id)
            .map(|step| &step.action_class)
            .collect();
        for class in &classes {
            if !class.is_recognized() {
                return Err(PlanError::Unrecognized);
            }
            if !class.accepts_trigger(&self.trigger.class) {
                return Err(PlanError::Trigger);
            }
        }
        match &target.binding {
            TargetBinding::File(file) => {
                let [class] = classes.as_slice() else {
                    return Err(PlanError::StepTarget);
                };
                if !class.is_filesystem() {
                    return Err(PlanError::Binding);
                }
                check_file_binding(class, file, self.principal.uid, &self.executor)?;
                if matches!(class, ActionClass::MoveToTrash)
                    && file.rule.is_none()
                    && self.uninstall.is_none()
                    && self.duplicates.is_none()
                    && self.worktree.is_none()
                    && file.tree_digest.is_none()
                {
                    return Err(PlanError::Binding);
                }
                Ok(file.charge)
            }
            TargetBinding::OwnerOperation(owner) => {
                let [class] = classes.as_slice() else {
                    return Err(PlanError::StepTarget);
                };
                if !matches!(class, ActionClass::RunOwnerOperation) {
                    return Err(PlanError::Binding);
                }
                check_owner_binding(
                    owner,
                    self.principal.uid,
                    &self.executor,
                    self.trigger.class.is_automatic(),
                    self.limits.execution_deadline,
                )?;
                Ok(owner.charge)
            }
            binding @ (TargetBinding::Application(_) | TargetBinding::Process(_)) => {
                use ActionClass::{ForceApplicationExit, RequestApplicationExit};
                let steps_agree: bool = match (&self.limits.escalation, classes.as_slice()) {
                    (Escalation::Unrecognized(_), _) => return Err(PlanError::Unrecognized),
                    (_, []) => return Err(PlanError::StepTarget),
                    (Escalation::None, [RequestApplicationExit])
                    | (
                        Escalation::ForceAfterGrace,
                        [RequestApplicationExit, ForceApplicationExit],
                    )
                    | (Escalation::ImmediateForce, [ForceApplicationExit]) => true,
                    _ => false,
                };
                if !steps_agree {
                    return Err(PlanError::Steps);
                }
                let uid: Uid = self.principal.uid;
                match binding {
                    TargetBinding::Application(application) => {
                        check_application_binding(application, uid, &self.executor)?;
                    }
                    TargetBinding::Process(process) => {
                        check_process_binding(process, uid, &self.executor, &self.trigger.class)?;
                    }
                    TargetBinding::File(_) | TargetBinding::OwnerOperation(_) => {
                        return Err(PlanError::Binding);
                    }
                }
                Ok(WorkCharge::ZERO)
            }
        }
    }

    fn check_worktree(&self) -> Result<(), PlanError> {
        let is_worktree_target = |target: &PlanTarget| {
            matches!(&target.binding, TargetBinding::File(FileBinding { rule: Some(rule), .. })
                if rule.id.as_str() == WORKTREE_RULE_ID)
        };
        let Some(worktree) = &self.worktree else {
            return if self.targets.iter().any(is_worktree_target) {
                Err(PlanError::Binding)
            } else {
                Ok(())
            };
        };
        if !matches!(self.trigger.class, TriggerClass::Manual) {
            return Err(PlanError::Trigger);
        }
        if !worktree.is_admissible() {
            return Err(PlanError::Binding);
        }
        let mut expected: Vec<(&LosslessPath, &FileObjectEvidence)> = Vec::new();
        if let Some(directory) = &worktree.directory {
            expected.push((&directory.path, &directory.object));
        }
        expected.push((&worktree.record, &worktree.record_object));
        if self.steps.len() != expected.len() || self.targets.len() != expected.len() {
            return Err(PlanError::Count);
        }
        for (step, (path, object)) in self.steps.iter().zip(expected) {
            if step.action_class != ActionClass::MoveToTrash {
                return Err(PlanError::Steps);
            }
            let target: &PlanTarget = self.target(&step.target_id).ok_or(PlanError::StepTarget)?;
            let TargetBinding::File(file) = &target.binding else {
                return Err(PlanError::Binding);
            };
            let mut joined: Vec<u8> = file.root_path.as_bytes().to_vec();
            joined.push(b'/');
            joined.extend_from_slice(file.relative_entry.as_bytes());
            let agrees: bool = is_worktree_target(target)
                && file.object.as_ref() == Some(object)
                && matches!(file.object_type, FileObjectType::Directory)
                && joined == path.as_bytes();
            if !agrees {
                return Err(PlanError::Binding);
            }
        }
        Ok(())
    }

    fn check_duplicates(&self) -> Result<(), PlanError> {
        let Some(duplicates) = &self.duplicates else {
            return Ok(());
        };
        if self.worktree.is_some() {
            return Err(PlanError::Binding);
        }
        if !matches!(self.trigger.class, TriggerClass::Manual) {
            return Err(PlanError::Trigger);
        }
        if duplicates.targets.len() != self.targets.len() {
            return Err(PlanError::Count);
        }
        if self
            .steps
            .iter()
            .any(|step| step.action_class != ActionClass::MoveToTrash)
        {
            return Err(PlanError::Steps);
        }
        let mut objects: BTreeSet<&FileObjectEvidence> = BTreeSet::new();
        let mut paths: BTreeSet<Vec<u8>> = BTreeSet::new();
        for (target, record) in self.targets.iter().zip(&duplicates.targets) {
            let TargetBinding::File(file) = &target.binding else {
                return Err(PlanError::Binding);
            };
            let Some(object) = file.object.as_ref() else {
                return Err(PlanError::Binding);
            };
            let agrees: bool = record.target_id == target.target_id
                && matches!(file.object_type, FileObjectType::RegularFile)
                && file.rule.is_none()
                && file.layout.is_none()
                && file.repositories.is_empty()
                && is_absolute_root(&record.kept.path);
            if !agrees {
                return Err(PlanError::Binding);
            }
            objects.insert(object);
            let mut joined: Vec<u8> = file.root_path.as_bytes().to_vec();
            joined.push(b'/');
            joined.extend_from_slice(file.relative_entry.as_bytes());
            paths.insert(joined);
        }
        let kept_is_target = duplicates.targets.iter().any(|record| {
            objects.contains(&record.kept.object) || paths.contains(record.kept.path.as_bytes())
        });
        if kept_is_target {
            return Err(PlanError::Binding);
        }
        Ok(())
    }

    fn check_uninstall(&self) -> Result<(), PlanError> {
        let Some(application) = &self.uninstall else {
            return Ok(());
        };
        if !matches!(self.trigger.class, TriggerClass::Manual) {
            return Err(PlanError::Trigger);
        }
        if self.worktree.is_some() || self.duplicates.is_some() || !application.is_admissible() {
            return Err(PlanError::Binding);
        }
        if matches!(self.principal.role, ClientRole::CodingAgent) {
            return Err(PlanError::Binding);
        }
        let first_agrees: bool = self.steps.len() == self.targets.len()
            && self
                .targets
                .first()
                .zip(self.steps.first())
                .is_some_and(|(target, step)| target.target_id == step.target_id);
        if !first_agrees {
            return Err(PlanError::Binding);
        }
        for (index, step) in self.steps.iter().enumerate() {
            if step.action_class != ActionClass::MoveToTrash {
                return Err(PlanError::Steps);
            }
            let target: &PlanTarget = self.target(&step.target_id).ok_or(PlanError::StepTarget)?;
            let TargetBinding::File(file) = &target.binding else {
                return Err(PlanError::Binding);
            };
            if file.rule.is_some() {
                return Err(PlanError::Binding);
            }
            if index == 0 {
                let mut joined: Vec<u8> = file.root_path.as_bytes().to_vec();
                joined.push(b'/');
                joined.extend_from_slice(file.relative_entry.as_bytes());
                let agrees: bool = file.object.as_ref() == Some(&application.bundle_object)
                    && matches!(file.object_type, FileObjectType::Directory)
                    && joined == application.bundle.as_bytes();
                if !agrees {
                    return Err(PlanError::Binding);
                }
            }
        }
        Ok(())
    }

    fn check_limits(&self, is_filesystem: bool, total: WorkCharge) -> Result<(), PlanError> {
        let limits = &self.limits;
        let zero = Nanoseconds::ZERO;
        if limits.execution_deadline == zero || limits.verification_window == zero {
            return Err(PlanError::Limits);
        }
        let limits_agree: bool = if is_filesystem {
            let no_force: bool = matches!(limits.escalation, Escalation::None);
            no_force
                && limits.grace.is_none()
                && limits.work.is_some_and(|work| total.fits_in(&work))
        } else {
            let grace_agrees: bool = if matches!(limits.escalation, Escalation::ForceAfterGrace) {
                limits.grace.is_some_and(|grace| grace > zero)
            } else {
                limits.grace.is_none()
            };
            limits.work.is_none() && grace_agrees
        };
        if limits_agree {
            Ok(())
        } else {
            Err(PlanError::Limits)
        }
    }
}

impl Check for PlanContent {
    type Error = PlanError;

    fn check(&self) -> Result<(), PlanError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanError::SchemaVersion);
        }
        if !self.principal.role.is_recognized() || !self.executor.is_recognized() {
            return Err(PlanError::Unrecognized);
        }
        let count_agrees = |count: usize| (1..=MAX_PLAN_TARGETS).contains(&count);
        if !count_agrees(self.targets.len()) || !count_agrees(self.steps.len()) {
            return Err(PlanError::Count);
        }
        let leftovers: usize = self
            .targets
            .iter()
            .filter(|target| {
                matches!(&target.binding, TargetBinding::Process(binding) if binding.session.is_some())
            })
            .count();
        if leftovers > MAX_LEFTOVER_TARGETS {
            return Err(PlanError::Count);
        }
        self.check_trigger()?;
        let is_helper: bool = matches!(self.executor, ExecutorRole::Helper);
        if self.authority.privilege_grant.is_some() != is_helper {
            return Err(PlanError::Authority);
        }

        let mut target_ids: BTreeSet<&TargetId> = BTreeSet::new();
        for target in &self.targets {
            if !target_ids.insert(&target.target_id) {
                return Err(PlanError::Duplicate);
            }
        }
        self.check_distinct_objects()?;
        self.check_roots()?;
        let mut step_ids: BTreeSet<&StepId> = BTreeSet::new();
        for step in &self.steps {
            if !step_ids.insert(&step.step_id) {
                return Err(PlanError::Duplicate);
            }
            if !target_ids.contains(&step.target_id) {
                return Err(PlanError::StepTarget);
            }
        }

        let mut total: WorkCharge = WorkCharge::ZERO;
        for target in &self.targets {
            let charge: WorkCharge = self.check_target(target)?;
            total = total.checked_add(charge).ok_or(PlanError::Limits)?;
        }
        let first: &ActionClass = &self.steps[0].action_class;
        let is_filesystem: bool = first.is_filesystem();
        let classes_agree: bool = self.steps.iter().all(|step| {
            if is_filesystem {
                &step.action_class == first
            } else {
                step.action_class.is_application_intervention()
            }
        });
        let mut owner_kinds = self
            .targets
            .iter()
            .filter_map(|target| match &target.binding {
                TargetBinding::OwnerOperation(owner) => Some(owner.operation),
                _ => None,
            });
        let first_kind = owner_kinds.next();
        let kinds_agree: bool = owner_kinds.all(|kind| Some(kind) == first_kind);
        if !classes_agree || !kinds_agree {
            return Err(PlanError::Steps);
        }
        self.check_limits(is_filesystem, total)?;

        if self.validity.created_at >= self.validity.expires_at {
            return Err(PlanError::Validity);
        }
        self.check_worktree()?;
        self.check_duplicates()?;
        self.check_uninstall()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "PlanWire")]
pub struct Plan {
    content: Checked<PlanContent>,
    digest: ContentDigest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanWire {
    content: PlanContent,
    digest: ContentDigest,
}

impl TryFrom<PlanWire> for Plan {
    type Error = PlanError;

    fn try_from(wire: PlanWire) -> Result<Self, Self::Error> {
        let plan = Self::seal(wire.content)?;
        if plan.digest == wire.digest {
            Ok(plan)
        } else {
            Err(PlanError::Digest)
        }
    }
}

impl Plan {
    pub fn seal(content: PlanContent) -> Result<Self, PlanError> {
        let content = Checked::new(content)?;
        let digest = ContentDigest::of_json(&*content).map_err(|_| PlanError::Digest)?;
        Ok(Self { content, digest })
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    pub fn state(&self) -> PlanState {
        PlanState::Prepared
    }

    pub fn is_expired(&self, clock: &EvaluationClock) -> bool {
        self.content.validity.is_expired(clock)
    }

    pub fn is_bound_by(&self, approval: &PlanApproval) -> bool {
        approval.plan_id == self.content.plan_id && approval.digest == self.digest
    }
}

impl Deref for Plan {
    type Target = PlanContent;

    fn deref(&self) -> &PlanContent {
        &self.content
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanApproval {
    pub plan_id: PlanId,
    pub digest: ContentDigest,
}
