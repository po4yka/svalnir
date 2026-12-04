//! Tests of the transport interface.

use std::time::{Duration, Instant};

use super::fake::FakePeer;
use super::{
    AGENT_SIGNING_IDENTIFIER, ALLOW_DYLD_ENVIRONMENT_VARIABLES_ENTITLEMENT, AuditToken,
    CS_DEBUGGED, CS_GET_TASK_ALLOW, CS_RUNTIME, CodeVerification, ConnectionCounter,
    ConnectionPeer, DISABLE_LIBRARY_VALIDATION_ENTITLEMENT, EntitlementValue, IdleClock,
    MACH_SERVICE_NAME, MAX_PEER_CONNECTIONS, MAX_PEER_CONNECTIONS_PER_USER, MAX_PENALIZED_MESSAGES,
    MAX_PENALIZED_USERS, MessageAdmission, MessagePeer, PENALTY_WINDOW, PeerFacts, PeerMismatch,
    PeerPolicy, PenaltyLimiter, PolicyError, SigningFacts, UnverifiedReason, check_hardening,
    requirement_text,
};
use svalnir_core::process::Uid;

use crate::request::{CodeIdentity, LoginSessionId};
use crate::testing::{SESSION, USER, agent_code, session};

#[test]
fn the_requirement_names_the_identifier_the_anchor_and_the_team() {
    let text: String = requirement_text(&agent_code()).unwrap();

    assert_eq!(
        text,
        "identifier \"dev.po4yka.svalnir.agent\" and anchor apple generic \
         and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
         and certificate leaf[subject.OU] = \"TEAM123456\""
    );
}

#[test]
fn an_identity_that_needs_an_escape_has_no_requirement() {
    // Each part is a permitted part of a code identity, and each has a
    // character that can change the meaning of a requirement text.
    for (identifier, team) in [
        ("dev.po4yka.svalnir.agent\"", "TEAM123456"),
        ("dev.po4yka.svalnir.agent", "TEAM\"or\"1"),
        ("dev.po4yka.svalnir.agent", "TEAM\\"),
        ("dev.po4yka.svalnir.*", "TEAM123456"),
        ("dev.po4yka.svalnir.agent", "TEAM=1"),
    ] {
        let identity: CodeIdentity = CodeIdentity::new(identifier, team).unwrap();
        assert_eq!(
            requirement_text(&identity),
            Err(PolicyError),
            "{identity:?}"
        );
    }
}

#[test]
fn a_build_with_no_team_identifier_verifies_no_peer() {
    match option_env!("SVALNIR_TEAM_IDENTIFIER") {
        None => {
            assert_eq!(PeerPolicy::compiled(), PeerPolicy::RefuseAll);
            assert_eq!(PeerPolicy::compiled().identity(), None);
        }
        Some(team) => {
            let identity: CodeIdentity = CodeIdentity::new(AGENT_SIGNING_IDENTIFIER, team).unwrap();
            assert_eq!(PeerPolicy::compiled(), PeerPolicy::Require(identity));
        }
    }
}

#[test]
fn the_names_of_the_product_have_the_product_prefix() {
    assert_eq!(MACH_SERVICE_NAME, "dev.po4yka.svalnir.privileged");
    assert_eq!(AGENT_SIGNING_IDENTIFIER, "dev.po4yka.svalnir.agent");
}

#[test]
fn an_audit_session_that_is_not_positive_is_not_a_login_session() {
    let verified = || CodeVerification::Verified(agent_code());
    for audit_session in [None, Some(0), Some(-1), Some(i64::from(u32::MAX) + 1)] {
        let facts: PeerFacts = PeerFacts::from_platform(verified(), Some(USER), audit_session);
        assert_eq!(facts.login_session(), None, "{audit_session:?}");
    }
    let facts: PeerFacts =
        PeerFacts::from_platform(verified(), Some(USER), Some(i64::from(SESSION)));
    assert_eq!(
        facts.login_session().map(LoginSessionId::get),
        Some(session(SESSION))
    );
    assert_eq!(facts.effective_uid().map(Uid::get), Some(USER));
}

#[test]
fn the_fake_peer_states_the_facts_that_a_test_gives() {
    let peer: FakePeer = FakePeer::verified(agent_code(), USER, session(SESSION));
    assert_eq!(
        peer.facts().code(),
        &CodeVerification::Verified(agent_code())
    );

    let unverified: FakePeer = peer.unverified(UnverifiedReason::Unsigned);
    assert_eq!(
        unverified.facts().code(),
        &CodeVerification::Unverified(UnverifiedReason::Unsigned)
    );
    // The user and the session stay: only the code check changed.
    assert_eq!(unverified.facts().effective_uid().map(Uid::get), Some(USER));
}

#[test]
fn the_penalty_limit_is_for_one_user_and_one_window() {
    let start: Instant = Instant::now();
    let mut limiter: PenaltyLimiter = PenaltyLimiter::default();

    for _ in 0..MAX_PENALIZED_MESSAGES {
        assert!(limiter.permits(USER, start));
        limiter.penalize(USER, start);
    }
    // The user is at its limit until the window is complete. Another user
    // is not.
    let before_end: Instant = start + (PENALTY_WINDOW / 2);
    assert!(!limiter.permits(USER, start));
    assert!(!limiter.permits(USER, before_end));
    assert!(limiter.permits(USER + 1, before_end));
    // A message in the window does not make the window longer.
    limiter.penalize(USER, before_end);
    assert!(limiter.permits(USER, start + PENALTY_WINDOW));
}

#[test]
fn the_penalty_limiter_counts_a_bounded_number_of_users() {
    let start: Instant = Instant::now();
    let mut limiter: PenaltyLimiter = PenaltyLimiter::default();
    let users: u32 = u32::try_from(MAX_PENALIZED_USERS).unwrap();
    for user in 0..users {
        limiter.penalize(user, start);
    }

    // The limiter cannot count one more user. The penalties of the other
    // users do not stop that user, and its own penalties are not kept.
    for _ in 0..=MAX_PENALIZED_MESSAGES {
        assert!(limiter.permits(users, start));
        limiter.penalize(users, start);
    }
    assert_eq!(limiter.users.len(), MAX_PENALIZED_USERS);
    // A user that the limiter counts still has its limit.
    for _ in 0..MAX_PENALIZED_MESSAGES {
        limiter.penalize(0, start);
    }
    assert!(!limiter.permits(0, start));
}

#[test]
fn the_connection_limit_is_for_one_user_and_for_the_transport() {
    let mut counter: ConnectionCounter = ConnectionCounter::default();

    // A user that opens connections and sends nothing gets its own
    // number of them, and each other user still gets a connection.
    for _ in 0..MAX_PEER_CONNECTIONS_PER_USER {
        assert!(counter.open(USER));
    }
    assert!(!counter.open(USER));
    assert!(counter.open(USER + 1));
    counter.close(USER);
    assert!(counter.open(USER));

    // The limit of the transport.
    let mut user: u32 = 10_000;
    while counter.open(user) {
        user += 1;
    }
    assert_eq!(counter.total, MAX_PEER_CONNECTIONS);
    assert!(!counter.open(user + 1));
    // A close of a user with no counted connection changes nothing.
    counter.close(user + 1);
    assert_eq!(counter.total, MAX_PEER_CONNECTIONS);
}

/// The audit token of a process of `uid` in `session` with `pid` and
/// `version`, in the word order of `bsm/libbsm.h`.
fn token(uid: u32, session: i32, pid: i32, version: u32) -> AuditToken {
    AuditToken::from_words([
        uid,
        uid,
        20,
        uid,
        20,
        pid.cast_unsigned(),
        session.cast_unsigned(),
        version,
    ])
}

const PID: i32 = 4242;

fn connection() -> ConnectionPeer {
    ConnectionPeer::new(USER, SESSION.cast_signed(), PID)
}

#[test]
fn the_facts_of_a_message_come_from_its_own_audit_token() {
    let mut peer: ConnectionPeer = connection();

    let admission: MessageAdmission = peer.admit(Some(token(USER, SESSION.cast_signed(), PID, 7)));

    assert_eq!(
        admission,
        MessageAdmission::Admitted(MessagePeer {
            effective_uid: USER,
            audit_session: SESSION.cast_signed(),
        })
    );
    // The same process generation is admitted again.
    assert!(admitted(peer.admit(Some(token(
        USER,
        SESSION.cast_signed(),
        PID,
        7
    )))));
}

/// Whether the transport handles the message.
fn admitted(admission: MessageAdmission) -> bool {
    matches!(admission, MessageAdmission::Admitted(_))
}

#[test]
fn a_message_of_another_user_session_or_process_is_refused() {
    let session: i32 = SESSION.cast_signed();
    for other in [
        token(USER + 1, session, PID, 7),
        token(0, session, PID, 7),
        token(USER, session + 1, PID, 7),
        token(USER, -1, PID, 7),
        token(USER, session, PID + 1, 7),
    ] {
        let mut peer: ConnectionPeer = connection();
        assert_eq!(
            peer.admit(Some(other)),
            MessageAdmission::RefusedAndClosed(PeerMismatch::Changed),
            "{other:?}"
        );
        // The refused message bound nothing: the peer of the connection
        // is still admitted, with any process version.
        assert!(admitted(peer.admit(Some(token(USER, session, PID, 9)))));
    }
}

#[test]
fn a_reused_process_identifier_is_refused_after_the_first_message() {
    let session: i32 = SESSION.cast_signed();
    let mut peer: ConnectionPeer = connection();
    assert!(admitted(peer.admit(Some(token(USER, session, PID, 7)))));

    // Another image with the same process identifier, user, and session.
    assert_eq!(
        peer.admit(Some(token(USER, session, PID, 8))),
        MessageAdmission::RefusedAndClosed(PeerMismatch::Changed)
    );
    assert!(admitted(peer.admit(Some(token(USER, session, PID, 7)))));
}

#[test]
fn a_message_with_no_token_or_no_process_is_refused() {
    let session: i32 = SESSION.cast_signed();
    let mut peer: ConnectionPeer = connection();
    assert_eq!(
        peer.admit(None),
        MessageAdmission::RefusedAndClosed(PeerMismatch::NoToken)
    );
    let mut no_process: ConnectionPeer = ConnectionPeer::new(USER, session, 0);
    assert_eq!(
        no_process.admit(Some(token(USER, session, 0, 7))),
        MessageAdmission::RefusedAndClosed(PeerMismatch::NoToken)
    );
    assert_eq!(
        no_process.admit(Some(token(USER, session, -1, 7))),
        MessageAdmission::RefusedAndClosed(PeerMismatch::NoToken)
    );
}

#[test]
fn the_words_of_an_audit_token_are_read_in_the_order_of_libbsm() {
    let token: AuditToken = AuditToken::from_words([1, 2, 3, 4, 5, 6, u32::MAX, 8]);
    assert_eq!(token.effective_uid(), 2);
    assert_eq!(token.pid(), 6);
    // `au_asid_t` is signed: the default session is -1, not a large
    // session number.
    assert_eq!(token.audit_session(), -1);
    assert_eq!(token.pid_version(), 8);
}

/// The signing facts of a hardened peer with no debugging entitlement.
fn hardened() -> SigningFacts {
    SigningFacts {
        // `CS_VALID | CS_RUNTIME`, as the kernel and the signature report
        // them for a signed agent.
        signature_flags: Some(CS_RUNTIME),
        dynamic_status: Some(0x1 | CS_RUNTIME),
        get_task_allow: EntitlementValue::Absent,
        disable_library_validation: EntitlementValue::Absent,
        allow_dyld_environment_variables: EntitlementValue::Absent,
    }
}

#[test]
fn a_hardened_peer_with_no_debugging_entitlement_passes_the_hardening_check() {
    assert_eq!(check_hardening(&hardened()), Ok(()));
    let explicitly_false: SigningFacts = SigningFacts {
        get_task_allow: EntitlementValue::False,
        ..hardened()
    };
    assert_eq!(check_hardening(&explicitly_false), Ok(()));
}

#[test]
fn a_peer_with_no_hardened_runtime_is_not_verified() {
    for flags in [0, 0x2, 0x2_0002, !CS_RUNTIME] {
        let facts: SigningFacts = SigningFacts {
            signature_flags: Some(flags),
            ..hardened()
        };
        assert_eq!(
            check_hardening(&facts),
            Err(UnverifiedReason::NotHardened),
            "{flags:#x}"
        );
    }
}

#[test]
fn a_peer_that_another_process_can_debug_is_not_verified() {
    for get_task_allow in [EntitlementValue::True, EntitlementValue::Other] {
        let facts: SigningFacts = SigningFacts {
            get_task_allow,
            ..hardened()
        };
        assert_eq!(
            check_hardening(&facts),
            Err(UnverifiedReason::Debuggable),
            "{get_task_allow:?}"
        );
    }
    for status in [CS_GET_TASK_ALLOW, CS_DEBUGGED] {
        let facts: SigningFacts = SigningFacts {
            dynamic_status: Some(0x1 | CS_RUNTIME | status),
            ..hardened()
        };
        assert_eq!(
            check_hardening(&facts),
            Err(UnverifiedReason::Debuggable),
            "{status:#x}"
        );
    }
}

/// The facts of a hardened peer whose entitlement `name` has `value`.
fn with_injection_entitlement(name: &str, value: EntitlementValue) -> SigningFacts {
    match name {
        DISABLE_LIBRARY_VALIDATION_ENTITLEMENT => SigningFacts {
            disable_library_validation: value,
            ..hardened()
        },
        ALLOW_DYLD_ENVIRONMENT_VARIABLES_ENTITLEMENT => SigningFacts {
            allow_dyld_environment_variables: value,
            ..hardened()
        },
        _ => unreachable!("not an injection entitlement: {name}"),
    }
}

const INJECTION_ENTITLEMENTS: [&str; 2] = [
    DISABLE_LIBRARY_VALIDATION_ENTITLEMENT,
    ALLOW_DYLD_ENVIRONMENT_VARIABLES_ENTITLEMENT,
];

#[test]
fn a_peer_with_an_injection_entitlement_that_is_true_is_not_verified() {
    for name in INJECTION_ENTITLEMENTS {
        assert_eq!(
            check_hardening(&with_injection_entitlement(name, EntitlementValue::True)),
            Err(UnverifiedReason::InjectionEntitlement),
            "{name}"
        );
    }
}

#[test]
fn a_peer_with_an_injection_entitlement_that_is_not_a_boolean_is_not_verified() {
    for name in INJECTION_ENTITLEMENTS {
        assert_eq!(
            check_hardening(&with_injection_entitlement(name, EntitlementValue::Other)),
            Err(UnverifiedReason::InjectionEntitlement),
            "{name}"
        );
    }
}

#[test]
fn a_peer_with_an_injection_entitlement_that_is_false_or_absent_passes() {
    for name in INJECTION_ENTITLEMENTS {
        for value in [EntitlementValue::False, EntitlementValue::Absent] {
            assert_eq!(
                check_hardening(&with_injection_entitlement(name, value)),
                Ok(()),
                "{name} {value:?}"
            );
        }
    }
}

#[test]
fn a_peer_with_both_injection_entitlements_is_not_verified() {
    let facts: SigningFacts = SigningFacts {
        disable_library_validation: EntitlementValue::True,
        allow_dyld_environment_variables: EntitlementValue::True,
        ..hardened()
    };
    assert_eq!(
        check_hardening(&facts),
        Err(UnverifiedReason::InjectionEntitlement)
    );
}

#[test]
fn the_injection_entitlements_have_the_names_of_the_platform() {
    assert_eq!(
        DISABLE_LIBRARY_VALIDATION_ENTITLEMENT,
        "com.apple.security.cs.disable-library-validation"
    );
    assert_eq!(
        ALLOW_DYLD_ENVIRONMENT_VARIABLES_ENTITLEMENT,
        "com.apple.security.cs.allow-dyld-environment-variables"
    );
}

#[test]
fn a_peer_whose_signing_facts_are_not_available_is_not_verified() {
    for facts in [
        SigningFacts {
            signature_flags: None,
            ..hardened()
        },
        SigningFacts {
            dynamic_status: None,
            ..hardened()
        },
    ] {
        assert_eq!(
            check_hardening(&facts),
            Err(UnverifiedReason::SigningInformationUnavailable),
            "{facts:?}"
        );
    }
}

#[test]
fn a_connection_with_no_complete_request_is_idle_after_the_timeout() {
    let start: Instant = Instant::now();
    let timeout: Duration = Duration::from_secs(30);
    let clock: IdleClock = IdleClock::new(start, timeout);

    assert_eq!(clock.remaining(start), Some(timeout));
    assert_eq!(
        clock.remaining(start + Duration::from_secs(10)),
        Some(Duration::from_secs(20))
    );
    assert_eq!(clock.remaining(start + timeout), None);
    assert_eq!(clock.remaining(start + timeout * 2), None);
}

#[test]
fn a_complete_request_starts_the_idle_time_again() {
    let start: Instant = Instant::now();
    let timeout: Duration = Duration::from_secs(30);
    let mut clock: IdleClock = IdleClock::new(start, timeout);

    clock.complete_request(start + Duration::from_secs(25));
    assert_eq!(
        clock.remaining(start + timeout),
        Some(Duration::from_secs(25))
    );
    // An earlier time does not move the start back.
    clock.complete_request(start);
    assert_eq!(
        clock.remaining(start + timeout),
        Some(Duration::from_secs(25))
    );
    assert_eq!(clock.remaining(start + Duration::from_secs(55)), None);
}
