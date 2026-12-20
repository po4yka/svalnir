use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use svalnir_core::action::{
    ActionClass, AfterSampleState, ClientRole, ExecutorRole, FileObjectType, Operation, Plan,
    PlanApproval, ResourceEffect, TargetBinding, TriggerClass,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{AdapterId, ExecutorEpochId};
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::volume::VolumeIdentity;

use super::{active_config, cleanup::review::trash_root, is_private_directory, new_id, principal};
use crate::controller::{AuthorityRecords, SharedAuthority};
use crate::coordinator::{
    ApplyOutcome, ApplyRequest, Coordinator, CoordinatorConfig, Dependencies, Phase, Start,
    SystemProbe,
};
use crate::executor::fs::{ApprovedRoots, ExecutorLimits, FsExecutor, FsExecutorConfig};
use crate::executor::owner::{OwnerExecutor, OwnerExecutorConfig};
use crate::executor::process::{
    DarwinProcessControl, ExecutorConfig, ExecutorContext, ProcessExecutor, SourceClock,
};
use crate::journal::{CoordinatorRole, JournalOptions, OperationJournal};
use crate::observe::{open_existing_journal, read_authority};
use crate::platform::{account, memory::CollectionContext, process::DarwinProcessSource, volume};
use crate::protection::ProtectedLocations;
use crate::rules::{ReviewedRules, SharedEnvironment, SourceEnvironment};
use crate::runtime::host::{EpochIds, SystemAgentClock, SystemMeasurements};
use crate::runtime::{ClockHandle, journal_path};
use crate::scan::ConsentGate;

#[derive(Debug, thiserror::Error)]
pub enum LocalTrashError {
    #[error("The Trash requires the account home and Full Disk Access for this window.")]
    Access,
    #[error("Review the Trash again. The plan must contain only selected top-level Trash entries.")]
    Scope,
    #[error("Another coordinator is running. Stop it before you delete selected Trash entries.")]
    Busy,
    #[error("The current configuration or operation journal is unavailable.")]
    Journal,
    #[error("The local coordinator could not start.")]
    Start,
    #[error("The coordinator refused the operation ({0}).")]
    Refused(String),
    #[error("The outcome is uncertain. Check History before another cleanup.")]
    Uncertain,
}

pub fn apply(state: &Path, home: &Path, plan: &Plan) -> Result<Operation, LocalTrashError> {
    let verified = account::verify_process_home().map_err(|_| LocalTrashError::Access)?;
    if std::fs::canonicalize(home).ok().as_ref() != Some(&verified) {
        return Err(LocalTrashError::Access);
    }
    let gate = ConsentGate {
        home: LosslessPath::from_path(&verified).map_err(|_| LocalTrashError::Access)?,
        full_disk_access: crate::capability::full_disk_access(),
        left_out: Vec::new(),
    };
    apply_in(
        state,
        &gate,
        plan,
        Arc::new(SourceEnvironment(DarwinProcessSource::new())),
    )
}

fn checked_volume(gate: &ConsentGate, plan: &Plan) -> Result<VolumeIdentity, LocalTrashError> {
    let root = trash_root(gate).map_err(|_| LocalTrashError::Access)?;
    let volume = volume::volume_at(&root.to_path_buf())
        .map_err(|_| LocalTrashError::Scope)?
        .identity;
    let selected = plan.targets.iter().all(|target| {
        let TargetBinding::File(file) = &target.binding else {
            return false;
        };
        let name = file.relative_entry.to_path_buf();
        file.root_path == root
            && file.volume_id == volume.volume_id
            && file.mount_id == volume.mount_id
            && file.rule.is_none()
            && file.tree_digest.is_some()
            && file.object.is_some()
            && matches!(
                file.object_type,
                FileObjectType::Directory | FileObjectType::RegularFile
            )
            && name.file_name() == Some(name.as_os_str())
            && name != Path::new(".DS_Store")
    });
    if !selected
        || plan.principal != principal(ClientRole::Gui)
        || plan.executor != ExecutorRole::User
        || plan.trigger.class != TriggerClass::Manual
        || !plan
            .steps
            .iter()
            .all(|step| step.action_class == ActionClass::DeleteSelectedFiles)
    {
        return Err(LocalTrashError::Scope);
    }
    Ok(volume)
}

fn apply_in(
    state: &Path,
    gate: &ConsentGate,
    plan: &Plan,
    environment: SharedEnvironment,
) -> Result<Operation, LocalTrashError> {
    let volume = checked_volume(gate, plan)?;
    let database = journal_path(state);
    if !is_private_directory(state) {
        return Err(LocalTrashError::Journal);
    }
    let journal = open_existing_journal(&database, &JournalOptions::default())
        .map_err(|_| LocalTrashError::Journal)?
        .ok_or(LocalTrashError::Journal)?;
    let epoch = ExecutorEpochId::new(new_id("gui")).map_err(|_| LocalTrashError::Start)?;
    let registry = ReviewedRules::new().map_err(|_| LocalTrashError::Start)?;
    let mut records = AuthorityRecords::new(plan.principal.uid, Box::new(registry));
    records.environment = Some(environment);
    records.locations = ProtectedLocations::resolve(Some(&gate.home.to_path_buf()), Some(state));
    let authority = SharedAuthority::new(records);
    let (config, dependencies) = dependencies(&epoch, &gate.home, volume, authority.clone())?;
    let Start::Coordinating(mut coordinator) =
        Coordinator::start(journal, &database, epoch, config, dependencies)
            .map_err(|_| LocalTrashError::Start)?
    else {
        return Err(LocalTrashError::Busy);
    };
    coordinator.stop_claims();
    let result = execute(&mut coordinator, &authority, plan);
    let released = coordinator.shutdown();
    match result {
        Ok(operation) if released.is_ok() || !operation.state().is_settled() => Ok(operation),
        Ok(_) => Err(LocalTrashError::Uncertain),
        Err(error) => Err(error),
    }
}

fn dependencies(
    epoch: &ExecutorEpochId,
    home: &LosslessPath,
    volume: VolumeIdentity,
    authority: SharedAuthority,
) -> Result<(CoordinatorConfig, Dependencies), LocalTrashError> {
    let adapter = |name: &str| AdapterId::new(name).map_err(|_| LocalTrashError::Start);
    let config = CoordinatorConfig {
        filesystem_adapter: adapter("svalnir.filesystem")?,
        process_adapter: adapter("macos.process")?,
        owner_adapter: adapter("svalnir.owner-operation")?,
        batch_targets: 8,
        poll_interval: Nanoseconds::new(250_000_000),
        volatile_capacity: 16,
        role: CoordinatorRole::Client,
    };
    let context =
        Arc::new(CollectionContext::for_current_process().map_err(|_| LocalTrashError::Start)?);
    let identity = context.identity();
    let application = ProcessExecutor::new(
        DarwinProcessSource::new(),
        DarwinProcessControl,
        SourceClock(DarwinProcessSource::new()),
        ExecutorContext {
            boot_id: identity.boot_id.clone(),
            clock_domain: identity.clock_domain.clone(),
            executor_epoch: epoch.clone(),
        },
        ExecutorConfig::default(),
    );
    let owner = OwnerExecutor::new(OwnerExecutorConfig::new(
        config.owner_adapter.clone(),
        home.clone(),
    ));
    let filesystem = FsExecutor::with_system_trash(&FsExecutorConfig {
        home_directory: home.clone(),
        limits: ExecutorLimits::default(),
    })
    .map_err(|_| LocalTrashError::Start)?;
    let dependencies = Dependencies {
        clock: Box::new(ClockHandle(Arc::new(SystemAgentClock::new(&context)))),
        authority: Box::new(authority),
        measurements: Box::new(SystemMeasurements::new(context, vec![volume])),
        ids: Box::new(EpochIds::new(epoch.clone())),
        filesystem: Box::new(filesystem),
        roots: ApprovedRoots::default(),
        application: Box::new(application),
        owner: Box::new(owner),
        probe: Box::new(SystemProbe::new(
            ApprovedRoots::default(),
            DarwinProcessSource::new(),
        )),
    };
    Ok((config, dependencies))
}

fn execute(
    coordinator: &mut Coordinator<OperationJournal>,
    authority: &SharedAuthority,
    plan: &Plan,
) -> Result<Operation, LocalTrashError> {
    for _ in 0..512 {
        if !coordinator.reconciliation_pending() {
            break;
        }
        coordinator.step();
    }
    let journal = coordinator.journal();
    let stored =
        read_authority(journal, plan.principal.uid).map_err(|_| LocalTrashError::Journal)?;
    let active = active_config(journal, &stored.state).map_err(|_| LocalTrashError::Journal)?;
    {
        let mut records = authority.records();
        records.protections = Some(active.config.protections().clone());
        records
            .install_state(journal, Some(stored.state), Some(stored.revision))
            .map_err(|_| LocalTrashError::Journal)?;
    }
    let request = ApplyRequest {
        approval: PlanApproval {
            plan_id: plan.plan_id.clone(),
            digest: plan.digest().clone(),
        },
        principal: principal(ClientRole::Gui),
        plan: None,
        incident: None,
    };
    let id = match coordinator.apply(request) {
        ApplyOutcome::Existing { operation } => return Ok(*operation),
        ApplyOutcome::Refused { error } => {
            return Err(LocalTrashError::Refused(error.code.to_string()));
        }
        ApplyOutcome::Admitted { operation_id } => operation_id,
    };
    let started = Instant::now();
    let bound = Duration::from_nanos(plan.limits.execution_deadline.get())
        .min(Duration::from_hours(2))
        + Duration::from_secs(15);
    loop {
        let progress = coordinator.step();
        let view = coordinator
            .operation(&id)
            .ok()
            .flatten()
            .ok_or(LocalTrashError::Uncertain)?;
        let pending = view.resource_effects.iter().any(|effect| {
            matches!(effect, ResourceEffect::Capacity(capacity)
                if capacity.after_sample().state == AfterSampleState::Pending)
        });
        if view.phase == Phase::Finished && !pending {
            if view.degraded_recording {
                return Err(LocalTrashError::Uncertain);
            }
            return Ok(view.operation);
        }
        if started.elapsed() >= bound {
            drop(coordinator.cancel_active());
            return Err(LocalTrashError::Uncertain);
        }
        if !progress.worked {
            std::thread::sleep(super::QUEUE_POLL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::cleanup::review::{list_trash, named_trash_entries};
    use crate::client::cleanup::trash::{
        ScanPlanInputs, SelectionInputs, build_scan_plan, scan_root, select_entries,
    };
    use crate::client::setup::{RevisionProposal, activate_revision};
    use crate::client::{control_time, create_state_directory};
    use crate::journal::CoordinatorLock;
    use crate::rules::fixture::{FixtureEnvironment, FixtureUse};
    use crate::scan::{CancellationToken, FullDiskAccess};
    use std::fs;
    use std::path::PathBuf;
    use svalnir_core::action::OperationState;
    use svalnir_core::config::parse_and_validate;
    use svalnir_core::id::{PlanId, PolicyRevisionId, ScanId};

    struct Fixture {
        _temp: tempfile::TempDir,
        gate: ConsentGate,
        state: PathBuf,
        trash: PathBuf,
        plan: Plan,
        environment: Arc<FixtureEnvironment>,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let home = temp.path().canonicalize().unwrap();
            let state = home.join("state");
            create_state_directory(&state).unwrap();
            let trash = home.join(".Trash");
            fs::create_dir(&trash).unwrap();
            fs::write(trash.join("remove"), b"output").unwrap();
            fs::write(trash.join("keep"), b"keep").unwrap();
            let gate = ConsentGate {
                home: LosslessPath::from_path(&home).unwrap(),
                full_disk_access: FullDiskAccess::Granted,
                left_out: vec![],
            };
            let mut journal =
                OperationJournal::open(&journal_path(&state), &JournalOptions::default()).unwrap();
            let gui = principal(ClientRole::Gui);
            let (clock, now) =
                control_time(&CollectionContext::for_current_process().unwrap()).unwrap();
            let stored = read_authority(&journal, gui.uid).unwrap();
            let text = "schema_version = 1\n";
            let checked = parse_and_validate(text);
            let config = checked.config().unwrap();
            let revision_id = PolicyRevisionId::new("policy_gui_1").unwrap();
            activate_revision(
                &mut journal,
                &stored,
                &RevisionProposal {
                    text,
                    config,
                    expected: None,
                    revision_id: revision_id.clone(),
                    principal: gui.uid,
                    now,
                },
                &ReviewedRules::new().unwrap(),
            )
            .unwrap();
            let scan = list_trash(
                &gate,
                ScanId::new("scan_gui_1").unwrap(),
                &CancellationToken::new(),
            )
            .unwrap();
            let named = named_trash_entries(&scan, &[PathBuf::from("remove")]).unwrap();
            let root = scan_root(&scan).unwrap();
            let entries = select_entries(
                &scan,
                &SelectionInputs {
                    root: &root,
                    permanent: true,
                    plan_text: "plan_gui_1",
                    home: Some(&home),
                    state_directory: Some(&state),
                    named: Some(&named),
                },
            )
            .unwrap();
            let plan = build_scan_plan(
                &ScanPlanInputs {
                    plan_id: &PlanId::new("plan_gui_1").unwrap(),
                    principal: &gui,
                    policy_revision: &revision_id,
                    config,
                    clock: &clock,
                    created_wall: now,
                    home: Some(&gate.home),
                    permanent: true,
                    entries: &entries.entries,
                    preset: None,
                },
                scan.started.wall,
            )
            .unwrap()
            .plan
            .unwrap();
            journal.try_record_plan(&plan).unwrap();
            Self {
                _temp: temp,
                gate,
                state,
                trash,
                plan,
                environment: Arc::new(FixtureEnvironment::days_later(0)),
            }
        }
        fn run(&self) -> Result<Operation, LocalTrashError> {
            apply_in(
                &self.state,
                &self.gate,
                &self.plan,
                self.environment.clone(),
            )
        }
    }

    #[test]
    fn the_local_coordinator_only_applies_the_reviewed_names_once() {
        let fixture = Fixture::new();
        let operation = fixture.run().unwrap();
        assert_eq!(
            operation.state(),
            &OperationState::Completed,
            "{operation:?}"
        );
        assert!(!fixture.trash.join("remove").exists());
        assert_eq!(fs::read(fixture.trash.join("keep")).unwrap(), b"keep");
        let journal = OperationJournal::open_read_only(&journal_path(&fixture.state)).unwrap();
        let effects = journal.resource_effects(operation.operation_id()).unwrap();
        let [
            ResourceEffect::Capacity(effect),
            ResourceEffect::FileWork(work),
        ] = effects.as_slice()
        else {
            panic!("{effects:?}")
        };
        assert_eq!(work.removed_entries.get(), 1);
        assert!(effect.delta().is_some());
        assert_ne!(effect.after_sample().state, AfterSampleState::Pending);
        assert!(effect.after_sample().samples >= 2);
        fs::write(fixture.trash.join("remove"), b"new file").unwrap();
        assert_eq!(
            fixture.run().unwrap().operation_id(),
            operation.operation_id()
        );
        assert_eq!(fs::read(fixture.trash.join("remove")).unwrap(), b"new file");
    }

    #[test]
    fn a_held_lock_or_lost_access_prevents_local_execution() {
        let mut fixture = Fixture::new();
        let lock =
            CoordinatorLock::try_acquire(&journal_path(&fixture.state), CoordinatorRole::Agent)
                .unwrap();
        assert!(matches!(fixture.run(), Err(LocalTrashError::Busy)));
        drop(lock);
        fixture.gate.full_disk_access = FullDiskAccess::NotGranted;
        assert!(matches!(fixture.run(), Err(LocalTrashError::Access)));
        assert!(fixture.trash.join("remove").exists());
    }

    #[test]
    fn active_files_in_the_trash_survive_confirmation() {
        let fixture = Fixture::new();
        fixture.environment.set_use(FixtureUse::InUse);
        let operation = fixture.run().unwrap();
        assert_eq!(
            operation.state(),
            &OperationState::NoAction,
            "{operation:?}"
        );
        assert!(fixture.trash.join("remove").exists());
    }

    #[test]
    fn local_execution_rechecks_the_policy_revision_and_the_gui_principal() {
        let fixture = Fixture::new();
        let mut other = (*fixture.plan).clone();
        other.principal = principal(ClientRole::Cli);
        assert!(matches!(
            checked_volume(&fixture.gate, &Plan::seal(other).unwrap()),
            Err(LocalTrashError::Scope)
        ));
        let mut journal =
            OperationJournal::open(&journal_path(&fixture.state), &JournalOptions::default())
                .unwrap();
        let uid = fixture.plan.principal.uid;
        let stored = read_authority(&journal, uid).unwrap();
        let text = "schema_version = 1\n[scan]\ninspection_interval = '1h'\n";
        let config = parse_and_validate(text);
        let (_, now) = control_time(&CollectionContext::for_current_process().unwrap()).unwrap();
        activate_revision(
            &mut journal,
            &stored,
            &RevisionProposal {
                text,
                config: config.config().unwrap(),
                expected: Some(fixture.plan.authority.policy_revision.clone()),
                revision_id: PolicyRevisionId::new("policy_gui_2").unwrap(),
                principal: uid,
                now,
            },
            &ReviewedRules::new().unwrap(),
        )
        .unwrap();
        assert!(matches!(fixture.run(), Err(LocalTrashError::Refused(_))));
        assert!(fixture.trash.join("remove").exists());
    }
}
