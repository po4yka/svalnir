//! The application and job instances of a process snapshot as candidates of
//! a memory-guard evaluation.
//!
//! Each function is pure: it reads a snapshot and no live process. A
//! candidate is one membership snapshot: the verified members of one
//! instance, their attributed footprint, the foreground status, and the hard
//! protection from the catalog of `svalnir_core::policy`.

use std::collections::{BTreeMap, BTreeSet};

use svalnir_core::id::{ApplicationInstanceId, MembershipSnapshotId, SampleId};
use svalnir_core::observation::{
    Coverage, MetricKind, Observation, Reading, Sample, Scope, Source, UnavailableReason, Unit,
    metric,
};
use svalnir_core::policy::{
    ApplicationCandidate, ControlPlaneProcess, ForegroundStatus, ProtectionContext, hard_protection,
};
use svalnir_core::process::{
    AttributionMethod, Pid, ProcessAssociation, ProcessIdentity, VerifiedMembership,
};
use svalnir_core::quantity::Bytes;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::inventory::{ForegroundState, ProcessRecord, ProcessSnapshot};

/// The largest number of ancestors that [`control_plane`] follows.
pub const MAX_CONTROL_PLANE_ANCESTORS: usize = 64;

/// The process with `own_pid` and its ancestors in `snapshot`, as the
/// control plane of a protection lookup.
///
/// The function follows the parent PID of each record. It stops at a parent
/// that is not in the snapshot, at a parent that is already in the result,
/// and after
/// [`MAX_CONTROL_PLANE_ANCESTORS`] ancestors. A snapshot has only the
/// processes of one user, so an ancestor of a different user is not in the
/// result; the catalog protects such a process by its owner.
///
/// Returns `None` when the snapshot has no record of `own_pid`: then the
/// ancestors are not known.
pub fn control_plane(snapshot: &ProcessSnapshot, own_pid: Pid) -> Option<Vec<ControlPlaneProcess>> {
    let mut chain: Vec<ControlPlaneProcess> = Vec::new();
    let mut current: &ProcessRecord = snapshot.find_pid(own_pid)?;
    loop {
        chain.push(ControlPlaneProcess {
            pid: current.identity.pid,
            start_time: current.identity.start_time,
        });
        if chain.len() > MAX_CONTROL_PLANE_ANCESTORS {
            break;
        }
        let Some(parent) = current.parent_pid.and_then(|pid| snapshot.find_pid(pid)) else {
            break;
        };
        // A parent that is already in the chain is a PID that was reused.
        if chain.iter().any(|member| member.pid == parent.identity.pid) {
            break;
        }
        current = parent;
    }
    Some(chain)
}

/// The control plane of the calling process in `snapshot`.
///
/// Returns `None` when the snapshot has no record of the calling process.
pub fn control_plane_of_this_process(
    snapshot: &ProcessSnapshot,
) -> Option<Vec<ControlPlaneProcess>> {
    let own_pid: Pid = i32::try_from(std::process::id())
        .ok()
        .and_then(|pid| Pid::new(pid).ok())?;
    control_plane(snapshot, own_pid)
}

/// The verified members of each application and job instance.
fn instances(snapshot: &ProcessSnapshot) -> BTreeMap<&ApplicationInstanceId, Vec<&ProcessRecord>> {
    let mut instances: BTreeMap<&ApplicationInstanceId, Vec<&ProcessRecord>> = BTreeMap::new();
    for record in &snapshot.records {
        if let Some(
            VerifiedMembership::Application { instance_id, .. }
            | VerifiedMembership::ManagedJob { instance_id, .. },
        ) = record.identity.association.verified_membership()
        {
            instances.entry(instance_id).or_default().push(record);
        }
    }
    instances
}

/// A 64-bit FNV-1a hash of the member identities, for the identity of a
/// membership snapshot. A different member set gives a different identity.
fn membership_fingerprint(members: &[&ProcessRecord]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for member in members {
        for byte in member
            .identity
            .generation_id
            .as_str()
            .bytes()
            .chain(std::iter::once(0))
        {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// The sum of the member footprints as one observation of the membership
/// snapshot. The observation has no value when a member has none: a sum
/// with a missing member is not the footprint of the application.
fn attributed_footprint(
    members: &[&ProcessRecord],
    membership: &MembershipSnapshotId,
    captured_at: WallTime,
) -> Option<Observation<Bytes>> {
    let first: &ProcessRecord = members.first()?;
    let first_sample: &Sample = first.metrics.sample();
    let mut reading: Reading<Bytes> = Reading::Available(Bytes::ZERO);
    let mut started: MonotonicNanos = first_sample.started_monotonic_ns;
    let mut finished: MonotonicNanos = first_sample.finished_monotonic_ns;
    for member in members {
        let footprint: &Observation<Bytes> = &member.metrics.footprint;
        started = started.min(footprint.sample.started_monotonic_ns);
        finished = finished.max(footprint.sample.finished_monotonic_ns);
        reading = match (reading, footprint.value(), &footprint.reading) {
            (Reading::Available(total), Some(bytes), _) => total.checked_add(*bytes).map_or(
                Reading::Unavailable(UnavailableReason::Overflow),
                Reading::Available,
            ),
            (Reading::Available(_), None, Reading::Unavailable(reason)) => {
                Reading::Unavailable(reason.clone())
            }
            (Reading::Available(_), None, _) => {
                Reading::Unavailable(UnavailableReason::InconsistentData)
            }
            (unavailable, _, _) => unavailable,
        };
    }
    let coverage: Coverage = if reading.is_available() {
        Coverage::Complete
    } else {
        Coverage::Partial
    };
    Some(Observation {
        metric_id: metric::APPLICATION_ATTRIBUTED_FOOTPRINT_BYTES,
        scope: Scope::application(membership.clone()),
        reading,
        unit: Unit::Byte,
        kind: MetricKind::Gauge,
        coverage,
        source: Source {
            native_field: "sum(ri_phys_footprint) of the membership snapshot".to_owned(),
            ..first.metrics.footprint.source.clone()
        },
        sample: Sample {
            sample_id: SampleId::new(format!("as-{}-{}", started.get(), first.identity.pid.get()))
                .ok()?,
            started_monotonic_ns: started,
            finished_monotonic_ns: finished,
            captured_at,
            ..first_sample.clone()
        },
    })
}

/// The foreground status of an instance from the states of its members.
fn foreground_status(members: &[&ProcessRecord]) -> ForegroundStatus {
    if members
        .iter()
        .any(|member| member.foreground == ForegroundState::Foreground)
    {
        ForegroundStatus::Foreground
    } else if members
        .iter()
        .all(|member| member.foreground == ForegroundState::Background)
    {
        ForegroundStatus::Background
    } else {
        ForegroundStatus::Unknown
    }
}

/// Which verified members of an instance a candidate binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberScope {
    /// The registered process of an application and its bundle helpers
    /// only, for an automatic plan.
    Bundle,
    /// Each process with a verified membership in the instance, for a
    /// manual stop that lists each bound process in its confirmation.
    Attributed,
}

/// The `BUNDLE/Contents/` prefix of the application bundle of a main
/// executable at `BUNDLE/Contents/MacOS/NAME`, where the last component of
/// `BUNDLE` ends with `.app` (ASCII case ignored).
///
/// `None` when the path is not absolute, has an empty, `.`, or `..`
/// component, or does not have that layout: then the application has no
/// bundle helper.
fn bundle_contents(executable: &[u8]) -> Option<&[u8]> {
    if !is_plain_absolute(executable) {
        return None;
    }
    // The components after the leading `/`.
    let components: Vec<&[u8]> = executable.get(1..)?.split(|byte| *byte == b'/').collect();
    let count: usize = components.len();
    let bundle: &[u8] = components.get(count.checked_sub(4)?)?;
    let suffix: &[u8] = b".app";
    let bundle_name_ok: bool = bundle.len() > suffix.len()
        && bundle
            .get(bundle.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix));
    if !bundle_name_ok
        || components.get(count - 3).copied() != Some(b"Contents".as_slice())
        || components.get(count - 2).copied() != Some(b"MacOS".as_slice())
    {
        return None;
    }
    // The length of `/BUNDLE/Contents/`: each component before `MacOS`
    // with the `/` before it, and the `/` after `Contents`.
    let prefix_len: usize = components
        .iter()
        .take(count - 2)
        .map(|component| component.len() + 1)
        .sum::<usize>()
        + 1;
    executable.get(..prefix_len)
}

/// Whether `path` is absolute and has no empty, `.`, or `..` component.
fn is_plain_absolute(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && path.get(1..).is_some_and(|rest| {
            rest.split(|byte| *byte == b'/')
                .all(|component| !component.is_empty() && component != b"." && component != b"..")
        })
}

/// Whether `helper` is an executable inside the application bundle of the
/// main executable `main`: below `BUNDLE/Contents/` by whole components,
/// with no empty, `.`, or `..` component.
///
/// The comparison is exact, byte for byte: a path that differs only in
/// case is not inside the bundle, so the check can only bind fewer
/// processes. A helper app, an XPC service, a login item, or a helper of a
/// framework of the bundle is inside it; a tool that a terminal of the
/// application started from another location is not.
fn is_bundle_helper(main: &[u8], helper: &[u8]) -> bool {
    let Some(contents) = bundle_contents(main) else {
        return false;
    };
    is_plain_absolute(helper) && helper.len() > contents.len() && helper.starts_with(contents)
}

/// The members of one instance that a candidate of `scope` binds.
///
/// With [`MemberScope::Bundle`], an application instance keeps its
/// registered process (`launch_services`) and each attributed process
/// (`responsible_process`) whose executable is inside the bundle of the
/// registered process. A descendant whose executable is outside the bundle,
/// for example a build daemon, a development server, or a coding agent
/// that a terminal of the application started, is not bound, also when it
/// was reparented to `launchd`. An application instance with no registered
/// process in the snapshot has no member. A managed-job instance keeps its
/// members: its membership is the job label, not descent.
fn scoped_members(members: Vec<&ProcessRecord>, scope: MemberScope) -> Vec<&ProcessRecord> {
    if scope == MemberScope::Attributed {
        return members;
    }
    let registered: Option<&[u8]> =
        members
            .iter()
            .find_map(|member| match &member.identity.association {
                ProcessAssociation::Application {
                    attribution: AttributionMethod::LaunchServices,
                    ..
                } => Some(
                    member
                        .identity
                        .executable
                        .as_ref()
                        .map_or(&[][..], |executable| executable.path.as_bytes()),
                ),
                _ => None,
            });
    let is_application: bool = members.iter().any(|member| {
        matches!(
            member.identity.association,
            ProcessAssociation::Application { .. }
        )
    });
    if !is_application {
        return members;
    }
    let Some(main) = registered else {
        return Vec::new();
    };
    members
        .into_iter()
        .filter(|member| match &member.identity.association {
            ProcessAssociation::Application {
                attribution: AttributionMethod::LaunchServices,
                ..
            } => true,
            ProcessAssociation::Application {
                attribution: AttributionMethod::ResponsibleProcess,
                ..
            } => member
                .identity
                .executable
                .as_ref()
                .is_some_and(|executable| is_bundle_helper(main, executable.path.as_bytes())),
            _ => false,
        })
        .collect()
}

/// The application and job instances of a process snapshot as candidates of
/// an automatic memory-guard evaluation.
///
/// Only a verified membership makes a process a member, and an application
/// candidate binds only its registered process and its bundle helpers
/// (`docs/ACTION_CONTRACTS.md` section 8: descendants are not
/// automatically included). A process that the application or one of its
/// helpers started from outside the bundle is in no candidate of this
/// function; [`attributed_application_candidates`] has it. The footprint
/// and the hard protection of each candidate are those of its bound
/// members: the hard protection comes from [`hard_protection`] with
/// `protection`, which the executor asks again for the same members. An
/// instance for which no membership identity or footprint observation can
/// be made has no candidate; [`instance_count`] counts it.
pub fn application_candidates(
    snapshot: &ProcessSnapshot,
    protection: &ProtectionContext<'_>,
) -> Vec<ApplicationCandidate> {
    scoped_candidates(snapshot, protection, MemberScope::Bundle)
}

/// The application and job instances of a process snapshot with each
/// verified member, for a manual stop that lists each bound process in its
/// confirmation.
///
/// Unlike [`application_candidates`], an application candidate also binds
/// each process that the system attributes to the application through its
/// responsible process, inside or outside the bundle. Do not use these
/// candidates for an automatic plan.
pub fn attributed_application_candidates(
    snapshot: &ProcessSnapshot,
    protection: &ProtectionContext<'_>,
) -> Vec<ApplicationCandidate> {
    scoped_candidates(snapshot, protection, MemberScope::Attributed)
}

/// The candidates of `snapshot` with the members of `scope`.
fn scoped_candidates(
    snapshot: &ProcessSnapshot,
    protection: &ProtectionContext<'_>,
    scope: MemberScope,
) -> Vec<ApplicationCandidate> {
    instances(snapshot)
        .into_iter()
        .filter_map(|(instance_id, members)| {
            let members: Vec<&ProcessRecord> = scoped_members(members, scope);
            if members.is_empty() {
                return None;
            }
            // The identity has the instance, the member count, and a hash of
            // the members, so a membership change makes a new identity.
            let instance: &str = instance_id.as_str();
            let instance: &str = instance.get(..80).unwrap_or(instance);
            let membership = MembershipSnapshotId::new(format!(
                "ms-{instance}-{}-{:016x}",
                members.len(),
                membership_fingerprint(&members)
            ))
            .ok()?;
            let processes: Vec<ProcessIdentity> = members
                .iter()
                .map(|member| member.identity.clone())
                .collect();
            Some(ApplicationCandidate {
                footprint: attributed_footprint(&members, &membership, snapshot.captured_at)?,
                hard_protection: hard_protection(&processes, protection),
                processes,
                membership_snapshot: membership,
                foreground: foreground_status(&members),
            })
        })
        .collect()
}

/// The number of application and job instances with a verified member.
pub fn instance_count(snapshot: &ProcessSnapshot) -> usize {
    snapshot
        .records
        .iter()
        .filter_map(
            |record| match record.identity.association.verified_membership() {
                Some(
                    VerifiedMembership::Application { instance_id, .. }
                    | VerifiedMembership::ManagedJob { instance_id, .. },
                ) => Some(instance_id),
                None => None,
            },
        )
        .collect::<BTreeSet<&ApplicationInstanceId>>()
        .len()
}

#[cfg(test)]
mod tests {
    use svalnir_core::observation::{Coverage, Reading, UnavailableReason};
    use svalnir_core::policy::{
        ControlPlaneProcess, ForegroundStatus, ProtectionContext, ProtectionFact,
    };
    use svalnir_core::process::Uid;
    use svalnir_core::quantity::Bytes;

    use super::super::fake::{FakeSource, USER, application, info, pid, usage};
    use super::super::inventory::ProcessSnapshot;
    use super::{
        MAX_CONTROL_PLANE_ANCESTORS, application_candidates, attributed_application_candidates,
        bundle_contents, control_plane, instance_count, is_bundle_helper,
    };

    const MIB: u64 = 1 << 20;
    const EDITOR: &str = "/Applications/Editor.app/Contents/MacOS/editor";
    const HELPER: &str = "/Applications/Editor.app/Contents/Helpers/helper";

    /// An editor (PID 200) with a helper (PID 201), a shell (PID 300) that is
    /// the parent of this tool (PID 301), and a process with no membership
    /// (PID 400).
    fn snapshot() -> ProcessSnapshot {
        let mut tool = info(301, 61);
        tool.parent_pid = Some(pid(300));
        FakeSource::new()
            .with_process(info(200, 50), EDITOR, usage(3_072 * MIB, MIB))
            .with_process(info(201, 51), HELPER, usage(1_024 * MIB, MIB))
            .with_process(
                info(300, 60),
                "/Applications/Term.app/Contents/MacOS/term",
                usage(MIB, MIB),
            )
            .with_process(tool, "/Users/me/bin/tool", usage(MIB, MIB))
            .with_process(info(400, 70), "/Users/me/bin/other", usage(MIB, MIB))
            .with_application(application(200, "com.example.editor", true))
            .with_application(application(300, "com.example.term", false))
            .with_responsible(201, 200)
            .collector()
            .collect()
            .unwrap()
    }

    fn context(control_plane: Option<&[ControlPlaneProcess]>) -> ProtectionContext<'_> {
        ProtectionContext {
            principal: Uid::new(USER),
            control_plane,
        }
    }

    #[test]
    fn candidates_have_only_verified_members() {
        let snapshot = snapshot();
        let candidates = application_candidates(&snapshot, &context(Some(&[])));
        // The editor and its helper are one instance, and the terminal is
        // one. The other two processes have no verified membership.
        assert_eq!(candidates.len(), 2);
        assert_eq!(instance_count(&snapshot), 2);
        let editor = candidates
            .iter()
            .find(|candidate| candidate.processes.len() == 2)
            .unwrap();
        assert_eq!(editor.foreground, ForegroundStatus::Foreground);
        assert_eq!(editor.footprint.value(), Some(&Bytes::new(4_096 * MIB)));
        assert_eq!(editor.footprint.coverage, Coverage::Complete);
        assert_eq!(
            editor.footprint.metric_id.as_str(),
            "application.attributed_footprint_bytes"
        );
        assert!(editor.membership_snapshot.as_str().starts_with("ms-"));
        assert_eq!(editor.hard_protection, ProtectionFact::NotProtected);

        // A different member set has a different identity.
        let mut smaller = snapshot.clone();
        smaller
            .records
            .retain(|record| record.identity.pid != pid(201));
        let other = application_candidates(&smaller, &context(Some(&[])));
        let other_editor = other
            .iter()
            .find(|candidate| candidate.processes[0].pid == pid(200))
            .unwrap();
        assert_ne!(other_editor.membership_snapshot, editor.membership_snapshot);
    }

    #[test]
    fn a_member_with_no_footprint_makes_the_sum_unavailable() {
        let mut snapshot = snapshot();
        let helper = snapshot
            .records
            .iter_mut()
            .find(|record| record.identity.pid == pid(201))
            .unwrap();
        helper.metrics.footprint.reading =
            Reading::Unavailable(UnavailableReason::PermissionDenied);
        let candidates = application_candidates(&snapshot, &context(Some(&[])));
        let editor = candidates
            .iter()
            .find(|candidate| candidate.processes.len() == 2)
            .unwrap();
        assert_eq!(editor.footprint.value(), None);
        assert_eq!(
            editor.footprint.reason(),
            Some(&UnavailableReason::PermissionDenied)
        );
        assert_eq!(editor.footprint.coverage, Coverage::Partial);
    }

    #[test]
    fn the_control_plane_is_this_process_and_its_ancestors_in_the_snapshot() {
        let snapshot = snapshot();
        let chain = control_plane(&snapshot, pid(301)).unwrap();
        // The tool and the shell. The parent of the shell is `launchd`,
        // which is not a process of the user.
        let pids: Vec<i32> = chain.iter().map(|member| member.pid.get()).collect();
        assert_eq!(pids, vec![301, 300]);
        assert_eq!(
            chain[1].start_time,
            snapshot.find_pid(pid(300)).unwrap().identity.start_time
        );

        // The terminal is an ancestor, so its instance is protected. The
        // editor is not.
        let candidates = application_candidates(&snapshot, &context(Some(&chain)));
        let protection = |process: i32| {
            candidates
                .iter()
                .find(|candidate| candidate.processes[0].pid == pid(process))
                .unwrap()
                .hard_protection
        };
        assert_eq!(protection(300), ProtectionFact::Protected);
        assert_eq!(protection(200), ProtectionFact::NotProtected);
    }

    #[test]
    fn a_snapshot_with_no_record_of_this_process_gives_no_control_plane() {
        let snapshot = snapshot();
        assert_eq!(control_plane(&snapshot, pid(999)), None);
        // With no control plane, no instance is known to be outside it.
        let candidates = application_candidates(&snapshot, &context(None));
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.hard_protection == ProtectionFact::Unknown)
        );
    }

    #[test]
    fn a_parent_cycle_ends_the_control_plane() {
        let mut first = info(500, 80);
        first.parent_pid = Some(pid(501));
        let mut second = info(501, 81);
        second.parent_pid = Some(pid(500));
        let snapshot: ProcessSnapshot = FakeSource::new()
            .with_process(first, "/Users/me/bin/a", usage(MIB, MIB))
            .with_process(second, "/Users/me/bin/b", usage(MIB, MIB))
            .collector()
            .collect()
            .unwrap();
        let chain = control_plane(&snapshot, pid(500)).unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn the_control_plane_has_a_limit_of_ancestors() {
        // A chain of 80 processes: each one is the child of the next.
        let mut source: FakeSource = FakeSource::new();
        for process in 1_000..1_080 {
            let mut record = info(process, 100);
            record.parent_pid = Some(pid(process + 1));
            source = source.with_process(record, "/Users/me/bin/link", usage(MIB, MIB));
        }
        let snapshot: ProcessSnapshot = source.collector().collect().unwrap();
        let chain = control_plane(&snapshot, pid(1_000)).unwrap();
        // This process and the permitted number of ancestors.
        assert_eq!(chain.len(), MAX_CONTROL_PLANE_ANCESTORS + 1);
        assert_eq!(chain[0].pid, pid(1_000));
    }

    const IDE: &str = "/Applications/IDE.app/Contents/MacOS/ide";

    /// An IDE (PID 200) with a helper app of a framework (PID 201), an XPC
    /// service that `launchd` started (PID 202), a build daemon that a
    /// terminal of the IDE started (PID 210, child of the helper), and a
    /// development server that was reparented to `launchd` (PID 211). The
    /// system names the IDE as responsible for each of them.
    fn ide_snapshot() -> ProcessSnapshot {
        let mut helper = info(201, 51);
        helper.parent_pid = Some(pid(200));
        let mut daemon = info(210, 60);
        daemon.parent_pid = Some(pid(201));
        FakeSource::new()
            .with_process(info(200, 50), IDE, usage(2_048 * MIB, MIB))
            .with_process(
                helper,
                "/Applications/IDE.app/Contents/Frameworks/IDE Helper.app/Contents/MacOS/IDE Helper",
                usage(512 * MIB, MIB),
            )
            .with_process(
                info(202, 52),
                "/Applications/IDE.app/Contents/XPCServices/index.xpc/Contents/MacOS/index",
                usage(256 * MIB, MIB),
            )
            .with_process(
                daemon,
                "/Users/me/.sdkman/candidates/java/current/bin/java",
                usage(4_096 * MIB, MIB),
            )
            .with_process(info(211, 61), "/opt/homebrew/bin/node", usage(1_024 * MIB, MIB))
            .with_application(application(200, "com.example.ide", false))
            .with_responsible(201, 200)
            .with_responsible(202, 200)
            .with_responsible(210, 200)
            .with_responsible(211, 200)
            .collector()
            .collect()
            .unwrap()
    }

    fn member_pids(candidate: &svalnir_core::policy::ApplicationCandidate) -> Vec<i32> {
        let mut pids: Vec<i32> = candidate
            .processes
            .iter()
            .map(|process| process.pid.get())
            .collect();
        pids.sort_unstable();
        pids
    }

    #[test]
    fn an_automatic_candidate_binds_the_application_and_its_bundle_helpers_only() {
        let snapshot = ide_snapshot();
        let automatic = application_candidates(&snapshot, &context(Some(&[])));
        assert_eq!(automatic.len(), 1);
        // The build daemon and the reparented server are outside the
        // bundle, so the automatic plan does not bind them, and their
        // footprint is not in the sum.
        assert_eq!(member_pids(&automatic[0]), vec![200, 201, 202]);
        assert_eq!(
            automatic[0].footprint.value(),
            Some(&Bytes::new(2_816 * MIB))
        );
        assert_eq!(automatic[0].hard_protection, ProtectionFact::NotProtected);

        // A manual stop lists each attributed process.
        let manual = attributed_application_candidates(&snapshot, &context(Some(&[])));
        assert_eq!(manual.len(), 1);
        assert_eq!(member_pids(&manual[0]), vec![200, 201, 202, 210, 211]);
        assert_ne!(
            manual[0].membership_snapshot,
            automatic[0].membership_snapshot
        );
    }

    #[test]
    fn an_application_with_no_bundle_layout_binds_its_registered_process_only() {
        let mut child = info(201, 51);
        child.parent_pid = Some(pid(200));
        let snapshot: ProcessSnapshot = FakeSource::new()
            .with_process(info(200, 50), "/Users/me/bin/tool", usage(MIB, MIB))
            .with_process(child, "/Users/me/bin/helper", usage(MIB, MIB))
            .with_application(application(200, "com.example.tool", false))
            .with_responsible(201, 200)
            .collector()
            .collect()
            .unwrap();
        let automatic = application_candidates(&snapshot, &context(Some(&[])));
        assert_eq!(automatic.len(), 1);
        assert_eq!(member_pids(&automatic[0]), vec![200]);
    }

    #[test]
    fn a_bundle_helper_is_below_the_contents_of_the_bundle_by_whole_components() {
        assert_eq!(
            bundle_contents(IDE.as_bytes()),
            Some(b"/Applications/IDE.app/Contents/".as_slice())
        );
        assert_eq!(
            bundle_contents(b"/Applications/IDE.APP/Contents/MacOS/ide"),
            Some(b"/Applications/IDE.APP/Contents/".as_slice())
        );
        // Not the layout of a bundle.
        for main in [
            b"/Users/me/bin/tool".as_slice(),
            b"/Applications/IDE/Contents/MacOS/ide",
            b"/.app/Contents/MacOS/ide",
            b"/Applications/IDE.app/Contents/Helpers/ide",
            b"/Applications/IDE.app/Contents/MacOS/",
            b"/Applications/../IDE.app/Contents/MacOS/ide",
            b"Applications/IDE.app/Contents/MacOS/ide",
            b"",
        ] {
            assert_eq!(bundle_contents(main), None, "{main:?}");
        }

        let main: &[u8] = IDE.as_bytes();
        for helper in [
            b"/Applications/IDE.app/Contents/Frameworks/H.framework/Versions/A/Helpers/h"
                .as_slice(),
            b"/Applications/IDE.app/Contents/Library/LoginItems/L.app/Contents/MacOS/l",
            b"/Applications/IDE.app/Contents/MacOS/ide",
        ] {
            assert!(is_bundle_helper(main, helper), "{helper:?}");
        }
        for outside in [
            b"/Applications/IDE.app.evil/Contents/MacOS/ide".as_slice(),
            b"/Applications/IDE.app/ContentsX/MacOS/x",
            b"/Applications/IDE.app/Contents/",
            b"/Applications/IDE.app/Contents",
            b"/Applications/IDE.app/Contents/../../Other.app/Contents/MacOS/o",
            b"/Applications/IDE.app/Contents/./MacOS/ide",
            b"/Applications/IDE.app/Contents//MacOS/ide",
            b"/applications/ide.app/Contents/MacOS/ide",
            b"/opt/homebrew/bin/node",
        ] {
            assert!(!is_bundle_helper(main, outside), "{outside:?}");
        }
        // A main executable with no bundle has no helper.
        assert!(!is_bundle_helper(b"/Users/me/bin/tool", b"/Users/me/bin/x"));
    }
}
