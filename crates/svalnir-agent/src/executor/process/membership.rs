//! The check of the membership of a group member immediately before its
//! call.
//!
//! Owning specification: `docs/INTERFACES.md` section 4 (owner decisions
//! of 2026-12-02 for the stop and the cancel) and
//! `docs/ACTION_CONTRACTS.md` section 8. Before the call to one member of
//! an application or managed-job instance, the executor reads the
//! membership of the process again, as well as its identity. A member that
//! left the instance gets no call, and its result gives the reason.
//!
//! | Membership | Fresh reading | Same when |
//! | --- | --- | --- |
//! | Registered process of an application (`launch_services`) | The application call compares the registered application of the PID, its bundle identifier, and its executable path | The call does not report a mismatch |
//! | Listed helper of an application (`responsible_process`) | `responsible_pid` of the member | It is the PID of the registered process of the same instance in the binding |
//! | Process of a managed job (`launchd_job`) | `job_label` of the member | It is the label of the binding |
//!
//! The responsible process of a process is set when the process starts,
//! and a child inherits it. A helper whose application process exited
//! keeps it, so the helper is still a member of the instance that it was
//! planned with; the identity check tells a replaced generation apart.
//!
//! An automatic plan, and a manual stop of a group with the default
//! [`crate::client::GroupMembership::Bundle`], binds only the registered
//! process and the helpers whose executable is inside the application
//! bundle ([`crate::platform::process::application_candidates`]). A
//! manual stop with [`crate::client::GroupMembership::Attributed`] also
//! binds the attributed processes outside the bundle; each of them is a
//! listed helper with the same check. The identity check compares the
//! executable path and file of the member with the plan before each call,
//! so a bound helper that runs a different executable, inside or outside
//! the bundle, gets no call; the membership check needs no second bundle
//! test, and the plan, not this check, holds the choice.

use svalnir_core::process::{AttributionMethod, ProcessAssociation, ProcessIdentity};

use crate::platform::process::ProcessSource;

/// The result of the check of the membership of one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MembershipCheck {
    /// The fresh reading shows the planned membership, or the call itself
    /// compares it.
    Same,
    /// The fresh reading shows a different membership: the process left
    /// the instance.
    Left,
    /// The membership cannot be read again: the query failed, the host has
    /// no such query, or the binding has no registered process for a
    /// helper.
    Unknown,
}

/// Checks the membership of `member` with a fresh reading of `source`.
/// `members` is the member list of the binding.
pub(super) fn check_membership<S: ProcessSource>(
    source: &S,
    member: &ProcessIdentity,
    members: &[ProcessIdentity],
    individual: bool,
) -> MembershipCheck {
    match &member.association {
        // A process with no membership is the one process of a process
        // target, which has no instance to leave.
        ProcessAssociation::Unattributed
        // The application call compares the registered application of the
        // PID with the binding immediately before the request.
        | ProcessAssociation::Application {
            attribution: AttributionMethod::LaunchServices,
            ..
        } => MembershipCheck::Same,
        ProcessAssociation::Application {
            instance_id,
            attribution: AttributionMethod::ResponsibleProcess,
            ..
        } => {
            if individual {
                let Ok(pid) = source.responsible_pid(member.pid) else {
                    return MembershipCheck::Unknown;
                };
                let Ok(info) = source.process_info(pid) else {
                    return MembershipCheck::Unknown;
                };
                return if pid != member.pid && info.pid == pid && !info.zombie
                    && info.start_time <= member.start_time
                    && crate::platform::process::application_instance(&info).as_ref() == Ok(instance_id)
                {
                    MembershipCheck::Same
                } else {
                    MembershipCheck::Left
                };
            }
            let owner = members.iter().find(|candidate| {
                matches!(
                    &candidate.association,
                    ProcessAssociation::Application {
                        instance_id: other,
                        attribution: AttributionMethod::LaunchServices,
                        ..
                    } if other == instance_id
                )
            });
            let Some(owner) = owner else {
                return MembershipCheck::Unknown;
            };
            match source.responsible_pid(member.pid) {
                Ok(responsible) if responsible == owner.pid => MembershipCheck::Same,
                Ok(_) => MembershipCheck::Left,
                // A process that exited has no reading; the identity check
                // reports the exit.
                Err(_) => MembershipCheck::Unknown,
            }
        }
        ProcessAssociation::ManagedJob {
            label,
            attribution: AttributionMethod::LaunchdJob,
            ..
        } => match source.job_label(member.pid) {
            Ok(Some(current)) if current == *label => MembershipCheck::Same,
            Ok(_) => MembershipCheck::Left,
            Err(_) => MembershipCheck::Unknown,
        },
        _ => MembershipCheck::Unknown,
    }
}
