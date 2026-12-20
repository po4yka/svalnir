//! The authority records behind the authority source of the coordinator.
//!
//! The coordinator reads the authority at admission, before each intent,
//! and immediately before each call. The runtime owns the records and
//! replaces them after each controller step and after each read of the
//! authority record of the journal. One mutex guards them; each critical
//! section copies or compares a few values and makes no file, journal, or
//! executor call.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use svalnir_core::action::{Plan, TriggerClass};
use svalnir_core::authority::ActionGrant;
use svalnir_core::config::UserLayout;
use svalnir_core::grant::{
    ActionRequest, AuthorityState, Authorization, AuthorizationContext, ControlClock,
    IncidentBudget, InstanceInhibition, Refusal, RefusalReason, authorize,
};
use svalnir_core::id::{IncidentId, PlanId};
use svalnir_core::plan::{CleanupMode, PlanMode};
use svalnir_core::policy::{
    ControlPlaneProcess, ForegroundStatus, LeftoverLimit, ProtectionContext, ProtectionFact,
    hard_protection, process_target_protection,
};
use svalnir_core::process::{ProcessIdentity, Uid};
use svalnir_core::rule::{RuleMode, RuleRef, RuleRegistry};

use super::model::{TriggerKey, TriggerRecord};
use crate::coordinator::{
    AuthoritySource, ForegroundCheck, RevisionSnapshot, TimeReading, TriggerStanding,
};
use crate::executor::fs::ApprovedRoots;
use crate::journal::{AgentRecord, OperationJournal, OperationJournalError};
use crate::protection::ProtectedLocations;
use crate::rules::projects::{
    AgentListing, AgentStatus as _, LazyAgents, PROJECT_RULE_ID, PaseoAgents, UnitRecheck,
};
use crate::rules::{ProducerActivity, SharedEnvironment};

/// The largest number of automatic plans whose trigger the records keep.
/// The oldest plan is removed first; a plan with no entry has a trigger
/// that is not known, which permits no dispatch.
pub const MAX_PLAN_TRIGGERS: usize = 64;

/// The records that the authority source reads.
pub struct AuthorityRecords {
    /// The user of the agent.
    pub principal: Uid,
    /// The authority record of the journal. `None` when the journal has no
    /// record that this build can use: each automatic step is then
    /// refused, and so is each manual step, which needs a policy revision.
    pub state: Option<AuthorityState>,
    revision_reader: Option<Box<OperationJournal>>,
    revision: Option<u64>,
    /// The inhibitions of this instance.
    pub inhibition: InstanceInhibition,
    /// The rule registry.
    pub registry: Box<dyn RuleRegistry + Send>,
    /// The budget record of each open incident.
    pub incidents: Vec<IncidentBudget>,
    /// The standing of each trigger at the latest controller step.
    pub triggers: Vec<TriggerRecord>,
    /// The trigger of each automatic plan, in the sequence of the plans.
    pub plans: Vec<(PlanId, TriggerKey)>,
    /// The processes of the control plane, for the hard-protection
    /// catalog.
    pub control_plane: Option<Vec<ControlPlaneProcess>>,
    /// The home directory of the user and the state directory of Svalnir,
    /// for the catalog of protected file locations. The default has no
    /// location, which gives each file target an unknown protection: the
    /// owner of the records sets the locations before a plan with a file
    /// target is applied.
    pub locations: ProtectedLocations,
    /// The `[protections]` table of the policy revision in effect. `None`
    /// when no configuration of an active revision is known: admission then
    /// refuses each plan, because an unknown table is not an empty one.
    pub protections: Option<svalnir_core::config::Protections>,
    /// The approved roots of this process for an automatic operation. The
    /// owner of the records resolves them from the rule declarations and
    /// the configuration in effect before it applies an automatic plan.
    pub automatic_roots: ApprovedRoots,
    /// The environment of the fresh activity check before a step of an
    /// eviction: the process table and the clock. `None` gives an unknown
    /// activity, which permits no eviction step.
    pub environment: Option<SharedEnvironment>,
    /// The layouts of `[[cleanup.projects.layouts]]` of the configuration
    /// in effect, for the check of a unit of `project.dependency-directory`
    /// with the layout `user-configured` before its step. With none, such a
    /// unit has an unknown layout, which permits no step.
    pub project_layouts: Vec<UserLayout>,
    /// The Paseo source of the configuration in effect, which the check of a
    /// unit of `project.dependency-directory` asks again before its step.
    /// The default source is off.
    pub project_agents: PaseoAgents,
    /// The fallback names of the default branch of the configuration in
    /// effect (`[cleanup.projects].worktree_default_branches`), for the
    /// check of a worktree step: the fact "landed" of the sealed binding is
    /// read again with the same list. With none, a repository with no
    /// `refs/remotes/origin/HEAD` has no default branch.
    pub worktree_default_branches: Vec<String>,
    /// `[memory_guard].protect_foreground` of the policy revision in
    /// effect, for the foreground check before each step of an automatic
    /// plan. The default is `true`: with no configuration known, an
    /// unknown setting does not turn the protection off.
    pub protect_foreground: bool,
}

impl fmt::Debug for AuthorityRecords {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorityRecords")
            .field("principal", &self.principal)
            .field("has_state", &self.state.is_some())
            .field("incidents", &self.incidents.len())
            .field("plans", &self.plans.len())
            .finish_non_exhaustive()
    }
}

impl AuthorityRecords {
    pub fn install_state(
        &mut self,
        journal: &OperationJournal,
        state: Option<AuthorityState>,
        revision: Option<u64>,
    ) -> Result<(), OperationJournalError> {
        self.revision = None;
        self.state = None;
        if self
            .revision_reader
            .as_ref()
            .is_none_or(|reader| reader.path() != journal.path())
        {
            self.revision_reader =
                Some(Box::new(OperationJournal::open_read_only(journal.path())?));
        }
        self.revision = revision;
        self.state = state;
        Ok(())
    }

    fn revision_is_current(&self) -> bool {
        self.revision_reader
            .as_ref()
            .zip(self.revision)
            .is_some_and(|(reader, expected)| {
                reader
                    .agent_record_revision(AgentRecord::Authority)
                    .is_ok_and(|current| current == expected)
            })
    }

    /// Records with no authority, no incident, and no trigger.
    pub fn new(principal: Uid, registry: Box<dyn RuleRegistry + Send>) -> Self {
        Self {
            principal,
            state: None,
            revision_reader: None,
            revision: None,
            inhibition: InstanceInhibition::default(),
            registry,
            incidents: Vec::new(),
            triggers: Vec::new(),
            plans: Vec::new(),
            control_plane: None,
            locations: ProtectedLocations::default(),
            protections: None,
            automatic_roots: ApprovedRoots::default(),
            environment: None,
            project_layouts: Vec::new(),
            project_agents: PaseoAgents::new(false, None),
            worktree_default_branches: Vec::new(),
            protect_foreground: true,
        }
    }

    /// Records the trigger of an automatic plan before the plan is given
    /// to the coordinator.
    pub fn bind_plan(&mut self, plan_id: PlanId, trigger: TriggerKey) {
        self.plans.retain(|(known, _)| known != &plan_id);
        if self.plans.len() >= MAX_PLAN_TRIGGERS {
            self.plans.remove(0);
        }
        self.plans.push((plan_id, trigger));
    }
}

/// The shared authority records. Each copy reads the same records.
#[derive(Debug, Clone)]
pub struct SharedAuthority(Arc<Mutex<AuthorityRecords>>);

impl SharedAuthority {
    /// Makes the shared records.
    pub fn new(records: AuthorityRecords) -> Self {
        Self(Arc::new(Mutex::new(records)))
    }

    /// The records. A poisoned lock still has complete records, because
    /// each update is an assignment of a complete value.
    pub fn records(&self) -> MutexGuard<'_, AuthorityRecords> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl AuthoritySource for SharedAuthority {
    fn authorize(
        &self,
        request: &ActionRequest<'_>,
        time: &TimeReading,
    ) -> Result<Authorization, Refusal> {
        let records = self.records();
        // With no record, the state of a user with no policy revision
        // refuses each step with a specific reason.
        let empty: AuthorityState = AuthorityState::new(records.principal);
        let context: AuthorizationContext<'_> = AuthorizationContext {
            state: records.state.as_ref().unwrap_or(&empty),
            inhibition: &records.inhibition,
            registry: records.registry.as_ref(),
            clock: ControlClock {
                clock: &time.clock,
                wall: time.wall,
            },
        };
        let authorization = authorize(&context, request)?;
        if !records.revision_is_current() {
            return Err(Refusal {
                reason: RefusalReason::PolicyRevisionMismatch,
                stage: request.stage.clone(),
                plan_id: request.plan.plan_id.clone(),
                step_id: request.step_id.clone(),
            });
        }
        Ok(authorization)
    }

    fn revisions(&self, mode: PlanMode, time: &TimeReading) -> RevisionSnapshot {
        let records = self.records();
        let Some(state) = &records.state else {
            return RevisionSnapshot::default();
        };
        // The rule revisions that can do the mode now. The eviction mode,
        // an owner operation, which uses the eviction mode of its rule, and
        // the `trash` mode of a rule (the plan of a linked Git worktree)
        // bind a rule.
        let rule_mode: Option<RuleMode> = match mode {
            PlanMode::Cleanup(CleanupMode::Evict) | PlanMode::Owner(_) => {
                Some(RuleMode::ManualEviction)
            }
            PlanMode::Cleanup(CleanupMode::Trash) => Some(RuleMode::ManualTrash),
            _ => None,
        };
        let rules = match rule_mode {
            Some(rule_mode) => records
                .registry
                .rules()
                .into_iter()
                .filter(|rule| rule.layouts.iter().any(|layout| layout.permits(&rule_mode)))
                .map(|rule| rule.reference.clone())
                .collect(),
            None => Vec::new(),
        };
        RevisionSnapshot {
            policy_revision: state
                .active
                .as_ref()
                .map(|active| active.revision.revision_id.clone()),
            action_grants: state
                .guards
                .iter()
                .filter_map(|guard| guard.grant.as_ref())
                .filter(|grant| grant.is_in_effect(time.wall))
                .map(ActionGrant::reference)
                .collect(),
            rules,
        }
    }

    fn incident(&self, incident_id: &IncidentId) -> Option<IncidentBudget> {
        self.records()
            .incidents
            .iter()
            .find(|budget| &budget.incident_id == incident_id)
            .cloned()
    }

    fn trigger(&self, plan: &Plan, _time: &TimeReading) -> TriggerStanding {
        let records = self.records();
        let Some((_, key)) = records
            .plans
            .iter()
            .find(|(plan_id, _)| plan_id == &plan.plan_id)
        else {
            return TriggerStanding::Unknown;
        };
        // The trigger class of a plan does not change: a plan of the
        // budget trigger is not supported by the global trigger.
        if key.class() != plan.trigger.class {
            return TriggerStanding::Unknown;
        }
        let standings: BTreeMap<&TriggerKey, &TriggerStanding> = records
            .triggers
            .iter()
            .map(|record| (&record.key, &record.standing))
            .collect();
        standings
            .get(key)
            .map_or(TriggerStanding::Unknown, |standing| (*standing).clone())
    }

    fn protection(
        &self,
        processes: &[ProcessIdentity],
        limit: Option<LeftoverLimit>,
    ) -> ProtectionFact {
        let records = self.records();
        let context: ProtectionContext<'_> = ProtectionContext {
            principal: records.principal,
            control_plane: records.control_plane.as_deref(),
        };
        // The limit applies to the one process of a process target only.
        match (processes, limit) {
            ([process], Some(limit)) => process_target_protection(process, &context, Some(limit)),
            _ => hard_protection(processes, &context),
        }
    }

    fn foreground(&self, processes: &[ProcessIdentity]) -> ForegroundCheck {
        // The reading of the running applications is outside the critical
        // section.
        let (protect, environment) = {
            let records = self.records();
            (records.protect_foreground, records.environment.clone())
        };
        if !protect {
            return ForegroundCheck::Permitted;
        }
        match environment.map(|environment| environment.foreground(processes)) {
            Some(ForegroundStatus::Background) => ForegroundCheck::Permitted,
            Some(ForegroundStatus::Foreground) => ForegroundCheck::Foreground,
            Some(ForegroundStatus::Unknown) | None => ForegroundCheck::Unknown,
        }
    }

    fn protected_locations(&self) -> ProtectedLocations {
        self.records().locations.clone()
    }

    fn protections(&self) -> Option<svalnir_core::config::Protections> {
        self.records().protections.clone()
    }

    fn automatic_roots(&self) -> ApprovedRoots {
        self.records().automatic_roots.clone()
    }

    fn producer_activity(&self, rule: &RuleRef) -> ProducerActivity {
        // The reading of the process table is outside the critical
        // section.
        let (environment, principal) = {
            let records = self.records();
            (records.environment.clone(), records.principal)
        };
        environment.map_or(ProducerActivity::Unknown, |environment| {
            environment.producer_activity(&rule.id, principal)
        })
    }

    fn owner_operation(&self, rule: &RuleRef) -> Option<svalnir_core::rule::owner::OwnerOperation> {
        self.records().registry.owner_operation(rule).cloned()
    }

    fn unit_use(&self, path: &std::path::Path) -> crate::rules::in_use::UnitUse {
        // The reading of the process table is outside the critical
        // section.
        let (environment, principal) = {
            let records = self.records();
            (records.environment.clone(), records.principal)
        };
        environment.map_or(
            crate::rules::in_use::UnitUse::Unknown {
                reason: "no_process_evidence",
                processes: Vec::new(),
                omitted: 0,
            },
            |environment| environment.unit_use(principal, path),
        )
    }

    fn worktree_recheck(
        &self,
        worktree: &svalnir_core::action::WorktreeBinding,
        stage: crate::rules::worktrees::WorktreeStage,
    ) -> UnitRecheck {
        // The reading of the filesystem and the Git queries are outside
        // the critical section.
        let (principal, locations, default_branches) = {
            let records = self.records();
            (
                records.principal,
                records.locations.clone(),
                records.worktree_default_branches.clone(),
            )
        };
        // The check reads no lifecycle state, so the declaration of this
        // build serves.
        let Ok(rule) = crate::rules::worktrees::WorktreeRule::new() else {
            return UnitRecheck::Unknown(crate::rules::worktrees::WORKTREE_RECHECK_UNAVAILABLE);
        };
        let git = crate::rules::git::GitTool::locate();
        rule.recheck(
            crate::rules::worktrees::WorktreeHost {
                principal,
                locations: &locations,
                user_exclusions: &[],
                git: git.as_ref().map_err(|problem| *problem),
                default_branches: &default_branches,
            },
            worktree,
            stage,
        )
    }

    fn unit_recheck(
        &self,
        rule: &RuleRef,
        layout: Option<&str>,
        root: &std::path::Path,
        path: &std::path::Path,
        admitted: &[svalnir_core::action::AdmittedRepository],
        trigger: &TriggerClass,
    ) -> UnitRecheck {
        // The reading of the filesystem and of the process table is
        // outside the critical section.
        let (environment, principal, layouts, source, quiet_period) = {
            let records = self.records();
            let quiet_period = if *trigger == TriggerClass::ScheduledEviction {
                let Some(schedule) = records
                    .state
                    .as_ref()
                    .and_then(|state| state.active.as_ref())
                    .and_then(|active| active.scope.disk.schedule.as_ref())
                    .filter(|schedule| schedule.approved_rules.contains(&rule.id))
                else {
                    return UnitRecheck::Unknown("schedule_not_active");
                };
                schedule.quiet_period
            } else {
                svalnir_core::quantity::Nanoseconds::ZERO
            };
            (
                records.environment.clone(),
                records.principal,
                records.project_layouts.clone(),
                records.project_agents.clone(),
                quiet_period,
            )
        };
        // One Paseo call for each check, only for the rule that has the
        // source, and only when the unit is there and the cheaper checks
        // pass.
        let project_rule: bool = rule.id.as_str() == PROJECT_RULE_ID;
        let agents = LazyAgents::new(|| {
            if project_rule {
                source.agent_listing()
            } else {
                AgentListing::Off
            }
        });
        environment.map_or(UnitRecheck::Unknown("no_process_evidence"), |environment| {
            if rule.id.as_str() == crate::rules::XCODE_DERIVED_DATA_RULE_ID
                && layout == Some(crate::rules::XCODE_DERIVED_DATA_LAYOUT)
                && admitted.is_empty()
            {
                let Ok(xcode) = crate::rules::XcodeDerivedDataRule::new() else {
                    return UnitRecheck::Unknown("unit_recheck_unavailable");
                };
                if xcode.rule().reference != *rule {
                    return UnitRecheck::Refused("unit_layout_changed");
                }
                return xcode.recheck_generated(
                    principal,
                    root,
                    path,
                    environment.as_ref(),
                    quiet_period,
                );
            }
            environment.unit_recheck(
                principal, rule, layout, root, path, &layouts, &agents, admitted,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use svalnir_core::action::TriggerClass;
    use svalnir_core::file::LosslessPath;
    use svalnir_core::id::{BootId, ProcessGenerationId};
    use svalnir_core::policy::{ControlPlaneProcess, ProtectionFact};
    use svalnir_core::process::{
        ExecutableIdentity, Pid, ProcessAssociation, ProcessIdentity, ProcessStartTime, Uid,
    };
    use svalnir_core::rule::{Rule, RuleRegistry};

    use super::{AuthorityRecords, SharedAuthority};
    use crate::coordinator::AuthoritySource as _;

    #[derive(Debug)]
    struct NoRules;

    impl RuleRegistry for NoRules {
        fn rules(&self) -> Vec<&Rule> {
            Vec::new()
        }
    }

    const USER: Uid = Uid::new(501);

    fn process(pid: i32, path: &str) -> ProcessIdentity {
        ProcessIdentity {
            generation_id: ProcessGenerationId::new(format!("pg-{pid}")).unwrap(),
            pid: Pid::new(pid).unwrap(),
            start_time: ProcessStartTime::new(1_000),
            uid: USER,
            boot_id: BootId::new("boot_1").unwrap(),
            executable: Some(ExecutableIdentity {
                path: LosslessPath::from_bytes(path).unwrap(),
                file: None,
                code_signature: None,
            }),
            association: ProcessAssociation::Unattributed,
        }
    }

    /// The protection port gives the fact of the catalog for the list of
    /// processes that it gets, also for the one process of a process
    /// target: the control plane of the records, the owner, and the
    /// executable are those of that one process.
    #[test]
    fn the_protection_of_one_process_is_the_fact_of_the_catalog_for_that_process() {
        let authority = SharedAuthority::new(AuthorityRecords::new(USER, Box::new(NoRules)));
        let tool: ProcessIdentity = process(4_242, "/opt/tools/bin/tool");
        // With no control plane in the records, the fact is not known.
        assert_eq!(
            authority.protection(std::slice::from_ref(&tool), None),
            ProtectionFact::Unknown
        );
        authority.records().control_plane = Some(vec![ControlPlaneProcess {
            pid: Pid::new(900).unwrap(),
            start_time: ProcessStartTime::new(1_000),
        }]);
        assert_eq!(
            authority.protection(std::slice::from_ref(&tool), None),
            ProtectionFact::NotProtected
        );
        // An ancestor of the agent, a process of a different user, and a
        // system executable are protected, each as the only process.
        let ancestor: ProcessIdentity = process(900, "/opt/tools/bin/shell");
        let mut other_user: ProcessIdentity = tool.clone();
        other_user.uid = Uid::new(502);
        let system: ProcessIdentity = process(4_243, "/bin/sleep");
        for protected in [&ancestor, &other_user, &system] {
            assert_eq!(
                authority.protection(std::slice::from_ref(protected), None),
                ProtectionFact::Protected,
                "{protected:?}"
            );
        }
        // No list is not "not protected".
        assert_ne!(
            authority.protection(&[], None),
            ProtectionFact::NotProtected
        );
        // The limit of the rule "System executable" applies to one process
        // with the facts of a leftover in a manual plan, and to nothing else.
        let mut script: ProcessIdentity = tool.clone();
        if let Some(executable) = script.executable.as_mut() {
            executable.path = LosslessPath::from_bytes("/usr/bin/python3").unwrap();
        }
        let facts = svalnir_core::session::SessionFacts {
            idle: None,
            markers: svalnir_core::session::SessionMarkers::from_names(["GEMINI_CLI"]),
            attribution: svalnir_core::session::SessionAttribution::Detached,
            leftover: true,
        };
        let limit =
            svalnir_core::policy::LeftoverLimit::for_target(&TriggerClass::Manual, Some(&facts));
        assert!(limit.is_some());
        assert_eq!(
            authority.protection(std::slice::from_ref(&script), None),
            ProtectionFact::Protected
        );
        assert_eq!(
            authority.protection(std::slice::from_ref(&script), limit),
            ProtectionFact::NotProtected
        );
        // Two members are an instance: the limit does not apply.
        assert_eq!(
            authority.protection(&[script, tool.clone()], limit),
            ProtectionFact::Protected
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_check_before_a_step_asks_paseo_only_for_the_project_rule_and_a_unit_that_is_there() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use std::sync::Arc;
        use std::time::Duration;

        use svalnir_core::id::{RuleId, RuleRevisionId};

        use crate::rules::fixture::FixtureEnvironment;
        use crate::rules::projects::PaseoAgents;

        let directory = tempfile::TempDir::new().unwrap();
        let home: std::path::PathBuf = std::fs::canonicalize(directory.path()).unwrap();
        let uid = Uid::new(std::fs::metadata(&home).unwrap().uid());
        // A program that records each call.
        let marker: std::path::PathBuf = home.join("asked");
        let program: std::path::PathBuf = home.join("paseo");
        std::fs::write(
            &program,
            format!("#!/bin/sh\necho x >> '{}'\necho '[]'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let calls = || std::fs::read_to_string(&marker).map_or(0, |text| text.lines().count());
        let root: std::path::PathBuf = home.join("Code");
        std::fs::create_dir_all(root.join("app/node_modules/pkg")).unwrap();
        std::fs::write(root.join("app/package.json"), b"{}").unwrap();
        let unit: std::path::PathBuf = root.join("app/node_modules");
        let records = {
            let mut records = AuthorityRecords::new(uid, Box::new(NoRules));
            records.environment = Some(Arc::new(FixtureEnvironment::days_later(0)));
            records.project_agents = PaseoAgents::new(true, Some(&home))
                .with_unchecked(program, Duration::from_secs(10));
            records
        };
        let authority = SharedAuthority::new(records);
        let rule = |id: &str| svalnir_core::rule::RuleRef {
            id: RuleId::new(id).unwrap(),
            revision: RuleRevisionId::new("r8").unwrap(),
        };
        // A unit that is gone ends the check before the listing.
        let gone: std::path::PathBuf = root.join("app/missing/node_modules");
        let _ = authority.unit_recheck(
            &rule("project.dependency-directory"),
            Some("node-modules"),
            &root,
            &gone,
            &[],
            &TriggerClass::Manual,
        );
        assert_eq!(calls(), 0);
        // Another rule never asks.
        let _ = authority.unit_recheck(
            &rule("yarn.cache"),
            None,
            &root,
            &unit,
            &[],
            &TriggerClass::Manual,
        );
        assert_eq!(calls(), 0);
        // The project rule asks once for a unit that is there.
        let _ = authority.unit_recheck(
            &rule("project.dependency-directory"),
            Some("node-modules"),
            &root,
            &unit,
            &[],
            &TriggerClass::Manual,
        );
        assert_eq!(calls(), 1);
    }
}
