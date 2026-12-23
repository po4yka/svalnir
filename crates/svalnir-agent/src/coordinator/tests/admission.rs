//! Admission: the refusals, the single coordinator, and the duplicates.

use svalnir_core::action::{
    ActionClass, ErrorFamily, Escalation, ExecutorRole, Journal as _, OperationState,
    PermittedNextStep, Plan, PlanContent, TargetBinding,
};
use svalnir_core::digest::ContentDigest;
use svalnir_core::id::{PolicyRevisionId, RuleId, RuleRevisionId};
use svalnir_core::policy::ProtectionFact;
use svalnir_core::rule::RuleRef;

use super::super::{ApplyOutcome, ApplyRequest, Start, code};
use super::support::{
    Bench, GRACE, NativeCall, NoRules, SECOND, START, admitted, approval, cleanup_content,
    cleanup_plan, open_journal, principal, process_stop_plan, queued, refusal, run, stop_content,
    stop_plan, stored_request,
};
use crate::journal::{RequestBody, RequestCompletion, RequestStatus};
use crate::rules::{
    EXPIRED_TEMPORARY_LAYOUT, EXPIRED_TEMPORARY_REVISION, EXPIRED_TEMPORARY_RULE_ID, ReviewedRules,
};

/// A bench with one file `a` and a stored permanent-removal plan for it.
fn bench_with_plan() -> (Bench, Plan, std::path::PathBuf) {
    let bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    bench.store(&plan);
    (bench, plan, file)
}

/// Asserts that a refusal left no operation, no intent, and no effect.
fn assert_nothing_changed(bench: &Bench, file: &std::path::Path) {
    assert!(file.exists());
    assert_eq!(bench.intents(), 0);
    let journal = open_journal(&bench.tree.database);
    assert_eq!(journal.unsettled_operation_count().unwrap(), 0);
}

#[test]
fn an_expired_plan_is_refused_and_changes_nothing() {
    let (mut bench, plan, file) = bench_with_plan();
    let mut coordinator = bench.start();
    bench.clock.advance(121 * SECOND);
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::PLAN_EXPIRED);
    assert_eq!(error.family, ErrorFamily::Limits);
    assert_eq!(
        error.permitted_next_step(),
        PermittedNextStep::RespectLimits
    );
    assert_nothing_changed(&bench, &file);
    // A refusal is not recorded: the journal has no consumption of the
    // plan, and the plan is expired for each later apply also.
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::PLAN_EXPIRED);
}

#[test]
fn an_approval_for_a_different_digest_is_refused() {
    let (mut bench, plan, file) = bench_with_plan();
    let mut coordinator = bench.start();
    let mut request = stored_request(&plan);
    request.approval.digest = ContentDigest::of_bytes(b"a different plan");
    let error = refusal(&mut coordinator, request);
    assert_eq!(error.code.as_str(), code::APPROVAL_MISMATCH);
    assert_eq!(error.family, ErrorFamily::Authority);
    assert_nothing_changed(&bench, &file);
}

#[test]
fn a_plan_of_a_different_policy_revision_is_refused() {
    let bench = Bench::new();
    let file = bench.tree.file("a");
    let mut content: PlanContent = cleanup_content(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    content.authority.policy_revision = PolicyRevisionId::new("policy_0").unwrap();
    let plan = Plan::seal(content).unwrap();
    bench.store(&plan);
    let mut bench = bench;
    let mut coordinator = bench.start();
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::POLICY_REVISION_CHANGED);
    assert_eq!(error.family, ErrorFamily::Authority);
    assert_nothing_changed(&bench, &file);
}

#[test]
fn a_plan_that_the_journal_does_not_have_is_refused() {
    let mut bench = Bench::new();
    let file = bench.tree.file("a");
    let plan = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    let mut coordinator = bench.start();
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::PLAN_NOT_FOUND);
    assert_eq!(error.family, ErrorFamily::Request);
    assert_nothing_changed(&bench, &file);
}

#[test]
fn a_plan_for_the_helper_and_a_protected_target_are_refused() {
    let mut bench = Bench::new();
    let member = bench.host.spawn(4242);
    let plan = stop_plan(
        "plan_1",
        vec![member.clone()],
        Escalation::None,
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    bench.authority.records().protection = ProtectionFact::Protected;
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::TARGET_PROTECTED);
    assert_eq!(error.family, ErrorFamily::Eligibility);
    // An unknown protection permits nothing.
    bench.authority.records().protection = ProtectionFact::Unknown;
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::TARGET_PROTECTED);
    assert_eq!(bench.host.calls(), Vec::new());

    bench.authority.records().protection = ProtectionFact::NotProtected;
    let file = bench.tree.file("a");
    let mut content: PlanContent = cleanup_content(
        "plan_2",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["a"],
        bench.clock.now(),
    );
    content.executor = ExecutorRole::Helper;
    // A helper plan is sealed only with a privilege grant.
    content.authority.privilege_grant = Some(svalnir_core::authority::PrivilegeGrantRef {
        grant_id: svalnir_core::id::PrivilegeGrantId::new("privilege_1").unwrap(),
        generation: svalnir_core::authority::Generation::new(1),
    });
    let plan = Plan::seal(content).unwrap();
    bench.store(&plan);
    let error = refusal(&mut coordinator, stored_request(&plan));
    assert_eq!(error.code.as_str(), code::HELPER_NOT_AVAILABLE);
    assert_eq!(error.family, ErrorFamily::Request);
    assert_eq!(bench.intents(), 0);
    assert!(file.exists());
}

#[test]
fn a_manual_eviction_with_a_proposed_rule_is_refused_and_the_trash_mode_is_not() {
    let bench = Bench::new();
    bench.authority.records().registry =
        NoRules(Some(ReviewedRules::new().unwrap()), Vec::new(), Vec::new());
    let file = bench.tree.file("a");
    let trashed = bench.tree.file("b");
    let mut content: PlanContent = cleanup_content(
        "plan_1",
        &bench.tree,
        &ActionClass::EvictRegenerableData,
        &["a"],
        bench.clock.now(),
    );
    for target in &mut content.targets {
        if let TargetBinding::File(binding) = &mut target.binding {
            binding.rule = Some(RuleRef {
                id: RuleId::new(EXPIRED_TEMPORARY_RULE_ID).unwrap(),
                revision: RuleRevisionId::new(EXPIRED_TEMPORARY_REVISION).unwrap(),
            });
            binding.layout = Some(EXPIRED_TEMPORARY_LAYOUT.to_owned());
            let home = svalnir_core::file::LosslessPath::from_path(bench.tree.home()).unwrap();
            binding.tree_digest =
                Some(crate::executor::fs::tree_digest(binding, Some(&home)).unwrap());
        }
    }
    let evict = Plan::seal(content).unwrap();
    let trash = cleanup_plan(
        "plan_2",
        &bench.tree,
        &ActionClass::MoveToTrash,
        &["b"],
        bench.clock.now(),
    );
    bench.store(&evict);
    bench.store(&trash);
    let mut bench = bench;
    let mut coordinator = bench.start();
    // The layout of the rule is in the proposed state, which permits no
    // mode: the eviction is refused also for a manual plan.
    let error = refusal(&mut coordinator, stored_request(&evict));
    assert_eq!(error.code.as_str(), "rule_mode_not_validated");
    assert_eq!(error.family, ErrorFamily::Eligibility);
    assert!(file.exists());
    // A Trash plan binds no rule, so the state of the rule does not
    // change it.
    let operation_id = admitted(&mut coordinator, stored_request(&trash));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(view.operation.state(), &OperationState::Completed);
    assert!(!trashed.exists());
}

#[test]
fn a_second_coordinator_is_told_to_enqueue_and_the_first_one_serves_the_request() {
    let (mut bench, plan, file) = bench_with_plan();
    let mut first = bench.start();
    // The second process does not get the lock.
    let Start::Busy {
        journal, holder, ..
    } = bench.try_start()
    else {
        panic!("two coordinators hold the lock");
    };
    // The holder is a coordinator of the bench, which has the client
    // role.
    assert_eq!(holder, crate::journal::CoordinatorRole::Client);
    let mut client = journal.inner;
    let request = queued(
        "request_1",
        RequestBody::Apply {
            approval: approval(&plan),
        },
        bench.clock.now(),
    );
    client.enqueue_request(&request).unwrap();
    assert_eq!(
        client.request_status(&request.request_id).unwrap(),
        Some(RequestStatus::Queued)
    );
    assert!(first.serve_queue());
    let Some(RequestStatus::Completed {
        completion: RequestCompletion::Operation { operation_id },
    }) = client.request_status(&request.request_id).unwrap()
    else {
        panic!("the request has no operation");
    };
    run(&mut first, &bench.clock, &operation_id);
    // The client reads the result by the operation identity.
    let stored = client.operation(&operation_id).unwrap().unwrap();
    assert_eq!(stored.state(), &OperationState::Completed);
    assert!(!file.exists());
}

#[test]
fn a_repeated_apply_returns_the_one_operation() {
    let (mut bench, plan, file) = bench_with_plan();
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    // Before the first step.
    let ApplyOutcome::Existing { operation } = coordinator.apply(stored_request(&plan)) else {
        panic!("a second operation was made");
    };
    assert_eq!(operation.operation_id(), &operation_id);
    run(&mut coordinator, &bench.clock, &operation_id);
    assert!(!file.exists());
    assert_eq!(bench.intents(), 1);
    // After the end, and also after the plan expired.
    bench.clock.advance(500 * SECOND);
    let ApplyOutcome::Existing { operation } = coordinator.apply(stored_request(&plan)) else {
        panic!("a second operation was made");
    };
    assert_eq!(operation.state(), &OperationState::Completed);
    assert_eq!(bench.intents(), 1);
    // A different user gets a conflict and no status of the operation.
    let mut other = stored_request(&plan);
    other.principal.uid = svalnir_core::process::Uid::new(principal().uid.get() + 1);
    let error = refusal(&mut coordinator, other);
    assert_eq!(error.family, ErrorFamily::Request);
}

#[test]
fn two_clients_that_apply_one_plan_get_one_operation_and_one_dispatch() {
    let (mut bench, plan, file) = bench_with_plan();
    let mut client = open_journal(&bench.tree.database);
    for name in ["request_1", "request_2"] {
        let request = queued(
            name,
            RequestBody::Apply {
                approval: approval(&plan),
            },
            bench.clock.now(),
        );
        client.enqueue_request(&request).unwrap();
    }
    let mut coordinator = bench.start();
    for _ in 0..20 {
        coordinator.step();
    }
    let mut operations = Vec::new();
    for name in ["request_1", "request_2"] {
        let id = svalnir_core::id::RequestId::new(name).unwrap();
        let Some(RequestStatus::Completed {
            completion: RequestCompletion::Operation { operation_id },
        }) = client.request_status(&id).unwrap()
        else {
            panic!("the request {name} has no operation");
        };
        operations.push(operation_id);
    }
    assert_eq!(operations[0], operations[1]);
    assert_eq!(bench.intents(), 1);
    assert!(!file.exists());
}

#[test]
fn a_duplicate_plan_identity_with_different_targets_is_rejected() {
    let (mut bench, plan, file) = bench_with_plan();
    let other_file = bench.tree.file("b");
    let different = cleanup_plan(
        "plan_1",
        &bench.tree,
        &ActionClass::DeleteSelectedFiles,
        &["b"],
        bench.clock.now(),
    );
    assert_ne!(plan.digest(), different.digest());
    let mut coordinator = bench.start();
    let request = ApplyRequest {
        approval: approval(&different),
        principal: principal(),
        plan: Some(different),
        incident: None,
    };
    let error = refusal(&mut coordinator, request);
    assert_eq!(error.code.as_str(), code::PLAN_CONFLICT);
    assert_eq!(error.family, ErrorFamily::Request);
    assert!(other_file.exists());
    assert_nothing_changed(&bench, &file);
}

#[test]
fn a_second_operation_on_a_leased_resource_is_refused_until_the_first_one_is_settled() {
    let mut bench = Bench::new();
    bench.tree.file("a");
    bench.tree.file("b");
    let now = bench.clock.now();
    let class = ActionClass::DeleteSelectedFiles;
    let first = cleanup_plan("plan_1", &bench.tree, &class, &["a"], now);
    let second = cleanup_plan("plan_2", &bench.tree, &class, &["b"], now);
    bench.store(&first);
    bench.store(&second);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&first));
    // The two plans have the same cleanup root.
    let error = refusal(&mut coordinator, stored_request(&second));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);
    assert_eq!(error.family, ErrorFamily::Limits);
    assert!(bench.tree.root.join("b").exists());
    run(&mut coordinator, &bench.clock, &operation_id);
    // The refusal changed nothing, so the plan can be applied now.
    let operation_id = admitted(&mut coordinator, stored_request(&second));
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(view.operation.state(), &OperationState::Completed);
    assert!(!bench.tree.root.join("b").exists());
}

#[test]
fn two_operations_on_different_processes_wait_in_sequence() {
    let mut bench = Bench::new();
    let first_member = bench.host.spawn(4242);
    let second_member = bench.host.spawn(4343);
    bench.host.world().exits_on_term.extend([4242, 4343]);
    let now = bench.clock.now();
    let first = stop_plan("plan_1", vec![first_member.clone()], Escalation::None, now);
    let second = Plan::seal(stop_content(
        "plan_2",
        vec![second_member],
        Escalation::None,
        now,
    ))
    .unwrap();
    // The same generation in a third plan is a lease conflict.
    let third = stop_plan("plan_3", vec![first_member], Escalation::None, now);
    for plan in [&first, &second, &third] {
        bench.store(plan);
    }
    let mut coordinator = bench.start();
    let first_id = admitted(&mut coordinator, stored_request(&first));
    let second_id = admitted(&mut coordinator, stored_request(&second));
    let error = refusal(&mut coordinator, stored_request(&third));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);
    // The second operation waits: one intervention action at a time.
    let waiting = coordinator.operation(&second_id).unwrap().unwrap();
    assert_eq!(waiting.phase, super::super::Phase::Waiting);
    let view = run(&mut coordinator, &bench.clock, &second_id);
    assert_eq!(view.operation.state(), &OperationState::Completed);
    let first_view = coordinator.operation(&first_id).unwrap().unwrap();
    assert_eq!(first_view.operation.state(), &OperationState::Completed);
}

#[test]
fn a_plan_with_a_target_of_one_process_signals_that_process_only() {
    use crate::executor::process::{GracefulSignal, ProcessSignal};
    use svalnir_core::action::{DispatchState, TargetEffect};
    let term = NativeCall::Signal(4_242, ProcessSignal::Graceful(GracefulSignal::default()));
    let kill = NativeCall::Signal(4_242, ProcessSignal::Kill);
    for (escalation, calls) in [
        (Escalation::None, vec![term.clone()]),
        (Escalation::ForceAfterGrace, vec![term, kill.clone()]),
        (Escalation::ImmediateForce, vec![kill]),
    ] {
        let mut bench = Bench::new();
        let process = bench.host.spawn(4_242);
        // A second process of the user, with the same executable name
        // pattern. It is not a target.
        bench.host.spawn(4_243);
        // The force signal ends the process. The graceful signal of the
        // strategy with a force step does not.
        let ignores_term: bool = matches!(escalation, Escalation::ForceAfterGrace);
        let plan = process_stop_plan("plan_1", process.clone(), escalation, bench.clock.now());
        assert!(matches!(plan.targets[0].binding, TargetBinding::Process(_)));
        bench.store(&plan);
        let mut coordinator = bench.start();
        let operation_id = admitted(&mut coordinator, stored_request(&plan));
        coordinator.step();
        if ignores_term {
            // The process runs to the end of the grace period.
            bench.clock.set(START + GRACE);
            coordinator.step();
            coordinator.step();
        }
        // The exit is an observation, not the return value of the signal.
        bench.host.world().processes.remove(&4_242);
        let view = run(&mut coordinator, &bench.clock, &operation_id);
        assert_eq!(bench.host.calls(), calls);
        assert_eq!(view.operation.state(), &OperationState::Completed);
        let last = view.operation.steps().last().unwrap();
        let [result] = last.results() else {
            panic!("a process target has one result for each step");
        };
        assert_eq!(result.effect, TargetEffect::ExitVerified);
        assert_eq!(result.dispatch, DispatchState::Submitted);
        assert_eq!(result.member.as_ref(), Some(&process.generation_id));
        assert!(bench.host.world().processes.contains_key(&4_243));
    }
}

#[test]
fn the_hard_protection_applies_to_a_target_of_one_process() {
    for fact in [ProtectionFact::Protected, ProtectionFact::Unknown] {
        for escalation in [Escalation::None, Escalation::ImmediateForce] {
            let mut bench = Bench::new();
            let process = bench.host.spawn(4_242);
            let plan = process_stop_plan("plan_1", process, escalation, bench.clock.now());
            bench.store(&plan);
            bench.authority.records().protection = fact;
            let mut coordinator = bench.start();
            let error = refusal(&mut coordinator, stored_request(&plan));
            assert_eq!(error.code.as_str(), code::TARGET_PROTECTED);
            assert_eq!(error.family, ErrorFamily::Eligibility);
            drop(coordinator);
            assert_eq!(bench.intents(), 0);
            assert_eq!(bench.host.calls(), Vec::new());
        }
    }
}

#[test]
fn a_protection_that_starts_after_admission_stops_the_step_of_one_process() {
    // The executor asks the catalog again at the dispatch boundary.
    let mut bench = Bench::new();
    let process = bench.host.spawn(4_242);
    let plan = process_stop_plan(
        "plan_1",
        process,
        Escalation::ImmediateForce,
        bench.clock.now(),
    );
    bench.store(&plan);
    let mut coordinator = bench.start();
    let operation_id = admitted(&mut coordinator, stored_request(&plan));
    bench.authority.records().protection = ProtectionFact::Protected;
    let view = run(&mut coordinator, &bench.clock, &operation_id);
    assert_eq!(bench.host.calls(), Vec::new());
    assert!(bench.host.world().processes.contains_key(&4_242));
    assert_ne!(view.operation.state(), &OperationState::Completed);
}

#[test]
fn a_target_of_one_process_takes_the_lease_of_its_generation() {
    // A second plan for the same process generation, as a process target
    // or as a member of an application target, waits or is refused: one
    // intervention on one generation at a time.
    let mut bench = Bench::new();
    let process = bench.host.spawn(4_242);
    let first = process_stop_plan(
        "plan_1",
        process.clone(),
        Escalation::None,
        bench.clock.now(),
    );
    let second = stop_plan(
        "plan_2",
        vec![process],
        Escalation::ImmediateForce,
        bench.clock.now(),
    );
    bench.store(&first);
    bench.store(&second);
    let mut coordinator = bench.start();
    admitted(&mut coordinator, stored_request(&first));
    coordinator.step();
    let error = refusal(&mut coordinator, stored_request(&second));
    assert_eq!(error.code.as_str(), code::LEASE_UNAVAILABLE);
    assert_eq!(bench.host.calls().len(), 1);
}

fn volume_lease_case(
    number: u32,
    domain: Option<&str>,
) -> (svalnir_core::volume::VolumeIdentity, TargetBinding) {
    use crate::controller::tests::support::volume;
    use svalnir_core::id::{CapacityDomainId, MountId, RootId, VolumeId};
    use svalnir_core::volume::{CapacityDomainKind, CapacityDomainMembership};

    let (_, plan, _) = bench_with_plan();
    let mut identity = volume(Some(100), 1).identity;
    identity.volume_id = VolumeId::new(format!("volume-{number}")).unwrap();
    identity.mount_id = MountId::new(format!("mount-{number}")).unwrap();
    identity.volume_uuid = Some(format!("uuid-{number}"));
    identity.filesystem_type = "apfs".to_owned();
    identity.capacity_domain = domain.map_or(CapacityDomainMembership::Unknown, |domain| {
        CapacityDomainMembership::Shared {
            domain_id: CapacityDomainId::new(domain).unwrap(),
            domain_kind: CapacityDomainKind::ApfsContainer,
        }
    });
    let mut binding = plan.targets[0].binding.clone();
    let TargetBinding::File(ref mut file) = binding else {
        panic!("expected a file binding")
    };
    file.volume_id = identity.volume_id.clone();
    file.mount_id = identity.mount_id.clone();
    file.root_id = RootId::new(format!("root-{number}")).unwrap();
    (identity, binding)
}

fn leases_of(
    binding: &TargetBinding,
    mounted: super::super::core::MountedVolumes,
) -> Vec<svalnir_core::action::LeaseResource> {
    super::super::core::lease_resources_of(
        std::iter::once(binding),
        &super::super::core::CapacityDomains::from(mounted),
    )
}

fn conflict(
    held: &[svalnir_core::action::LeaseResource],
    wanted: &[svalnir_core::action::LeaseResource],
) -> bool {
    use super::super::ledger::Ledger;
    use crate::runtime::host::EpochIds;
    use svalnir_core::id::{ExecutorEpochId, OperationId};
    use svalnir_core::time::MonotonicNanos;

    let epoch = ExecutorEpochId::new("epoch").unwrap();
    let first = OperationId::new("op-1").unwrap();
    let second = OperationId::new("op-2").unwrap();
    let expiry = MonotonicNanos::new(100);
    let refused = |recovered: bool| {
        let mut ids = EpochIds::new(epoch.clone());
        let mut ledger = Ledger::new(epoch.clone(), false, MonotonicNanos::new(0));
        if recovered {
            ledger.hold_unknown(&first, held.to_vec());
        } else {
            ledger
                .acquire_leases(held, &first, expiry, &mut ids)
                .unwrap();
        }
        match ledger.acquire_leases(wanted, &second, expiry, &mut ids) {
            Ok(_) => false,
            Err(refusal) => {
                assert_eq!(refusal.code, code::LEASE_UNAVAILABLE);
                true
            }
        }
    };
    let running = refused(false);
    assert_eq!(running, refused(true));
    running
}

#[test]
fn volumes_in_one_container_conflict_for_running_and_recovered_operations() {
    use super::super::core::MountedVolumes;
    let cases = [
        volume_lease_case(1, Some("shared")),
        volume_lease_case(2, Some("shared")),
        volume_lease_case(3, Some("other")),
        volume_lease_case(4, None),
    ];
    let mounted = || {
        MountedVolumes::new(
            cases.iter().map(|(identity, _)| identity.clone()).collect(),
            true,
        )
    };
    let leases: Vec<_> = cases
        .iter()
        .map(|(_, binding)| leases_of(binding, mounted()))
        .collect();
    assert!(conflict(&leases[0], &leases[1]));
    assert!(!conflict(&leases[0], &leases[2]));
    for other in 0..3 {
        assert!(conflict(&leases[3], &leases[other]));
        assert!(conflict(&leases[other], &leases[3]));
    }
}

#[test]
fn an_operation_of_an_absent_volume_blocks_that_volume_only() {
    use super::super::core::MountedVolumes;
    let (gone, gone_binding) = volume_lease_case(1, Some("shared"));
    let (present, present_binding) = volume_lease_case(2, Some("other"));
    let without = |complete| MountedVolumes::new(vec![present.clone()], complete);
    let wanted = leases_of(&present_binding, without(true));

    let absent = leases_of(&gone_binding, without(true));
    assert!(!conflict(&absent, &wanted));
    assert!(conflict(&absent, &absent));

    assert!(conflict(&leases_of(&gone_binding, without(false)), &wanted));
    assert!(conflict(
        &leases_of(&gone_binding, MountedVolumes::default()),
        &wanted
    ));
    let mut unnamed = present.clone();
    unnamed.volume_uuid = None;
    assert!(!MountedVolumes::new(vec![present.clone(), unnamed], true).complete);

    let mut remounted = gone;
    remounted.mount_id = svalnir_core::id::MountId::new("mount-after-restart").unwrap();
    let returned = leases_of(
        &gone_binding,
        MountedVolumes::new(vec![remounted, present.clone()], true),
    );
    assert!(!conflict(&returned, &wanted));
    assert!(returned.iter().any(|lease| matches!(
        lease,
        svalnir_core::action::LeaseResource::CapacityDomain(_)
    )));
}
