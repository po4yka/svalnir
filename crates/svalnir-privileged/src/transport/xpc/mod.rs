//! The macOS XPC transport of the helper.
//!
//! # The frame
//!
//! A request is one XPC dictionary with exactly one entry: the key
//! `request` with a data value, the JSON form of one
//! [`HelperRequest`](crate::request::HelperRequest). The reply is the reply
//! dictionary of that message with one entry: the key `response` with a
//! data value, the JSON form of one
//! [`HelperResponse`](crate::response::HelperResponse). Each other message
//! is not a request frame. The dictionary has no other typed value, so the
//! strict decoder of the request sees each byte that the peer sent.
//!
//! # The facts of the peer
//!
//! | Fact | Call |
//! | --- | --- |
//! | Code identity | `SecCodeCreateWithXPCMessage` for the message, then `SecCodeCheckValidity` against the requirement of the [`PeerPolicy`], then `SecCodeCopySigningInformation` of the same code object: the hardened runtime flag, none of the entitlements `com.apple.security.get-task-allow`, `com.apple.security.cs.disable-library-validation`, and `com.apple.security.cs.allow-dyld-environment-variables`, and a process that the kernel reports as neither debuggable nor debugged |
//! | Effective user | The audit token of the message (`xpc_dictionary_get_audit_token`) |
//! | Login session | The audit session identifier of the same audit token |
//!
//! At a new connection the transport records the effective user, the
//! audit session, and the process identifier that XPC reports for it
//! (`xpc_connection_get_euid`, `xpc_connection_get_asid`, and
//! `xpc_connection_get_pid`). The first message binds the connection to
//! the process version of its audit token. A message whose token names
//! another user, session, process, or process version, or that has no
//! token, gets the refusal of a peer that is not verified
//! (`helper_peer_unverified`) as its reply. The transport then cancels the
//! connection and counts one penalized message of the user of the
//! connection. It calls no code identity API for the message and gives no
//! byte of it to the handler.
//!
//! The Mach service listener also gives the requirement to XPC with
//! `xpc_connection_set_peer_code_signing_requirement` (macOS 12 and
//! later), so XPC drops a request of a peer that does not satisfy it before
//! the handler runs. The check of each message stays: it is the result
//! that the service gets.
//!
//! With [`PeerPolicy::RefuseAll`] the transport calls no code identity API
//! and reports each peer as not verified.
//!
//! # Limits
//!
//! The transport has one serial queue: the helper handles one message at a
//! time. It cancels a peer connection with no complete request for
//! [`PEER_IDLE_TIMEOUT`], from the connection or
//! from its last request that the handler did not penalize: a timer on the
//! same queue checks the idle time of the connection. It keeps at most
//! [`MAX_PEER_CONNECTIONS_PER_USER`](super::MAX_PEER_CONNECTIONS_PER_USER)
//! live peer connections of one user and
//! [`MAX_PEER_CONNECTIONS`](super::MAX_PEER_CONNECTIONS) in all, and cancels
//! a new one over a limit. After
//! [`MAX_PENALIZED_MESSAGES`](super::MAX_PENALIZED_MESSAGES) penalized
//! messages of one user in one window, it cancels each connection of that
//! user at its next message, with no reply and no code identity check,
//! until the window is complete.
//!
//! # What is not validated
//!
//! No signed peer was available for this code. The requirement text, the
//! behavior of the two code identity calls for a Developer ID peer, and
//! the registration as a launch daemon are native validation gates
//! (`docs/INTERFACES.md` section 9).

#[expect(
    unsafe_code,
    reason = "the XPC, libdispatch, and Security calls of the transport; each block has its safety argument"
)]
mod sys;

#[cfg(test)]
mod tests;

use std::ffi::{CStr, CString};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::{
    AuditToken, CodeVerification, ConnectionCounter, ConnectionPeer, IdleClock, MessageAdmission,
    PEER_IDLE_TIMEOUT, PeerFacts, PeerPolicy, PenaltyLimiter, Reply, RequestHandler, Transport,
    TransportError, UnverifiedReason, check_hardening, requirement_text,
};
use crate::request::{CodeIdentity, MAX_ENCODED_REQUEST_BYTES};

/// The key of the request data in a request dictionary.
pub const REQUEST_KEY: &CStr = c"request";

/// The key of the response data in a reply dictionary.
pub const RESPONSE_KEY: &CStr = c"response";

/// The label of the serial queue of the transport.
const QUEUE_LABEL: &CStr = c"dev.po4yka.svalnir.privileged.transport";

/// The code identity check of the transport.
#[derive(Debug)]
enum Verifier {
    /// No peer can be verified.
    RefuseAll,
    /// A peer is verified when its code satisfies the requirement.
    Require {
        identity: CodeIdentity,
        text: CString,
        requirement: sys::Requirement,
    },
}

impl Verifier {
    fn new(policy: &PeerPolicy) -> Result<Self, TransportError> {
        match policy {
            PeerPolicy::RefuseAll => Ok(Self::RefuseAll),
            PeerPolicy::Require(identity) => {
                Self::with_text(identity.clone(), &requirement_text(identity)?)
            }
        }
    }

    fn with_text(identity: CodeIdentity, text: &str) -> Result<Self, TransportError> {
        let requirement: sys::Requirement = sys::Requirement::compile(text)
            .map_err(|status: i32| TransportError::Requirement { status })?;
        let text: CString =
            CString::new(text).map_err(|_| TransportError::Requirement { status: -1 })?;
        Ok(Self::Require {
            identity,
            text,
            requirement,
        })
    }

    fn verify(&self, message: sys::Message<'_>) -> CodeVerification {
        match self {
            Self::RefuseAll => CodeVerification::Unverified(UnverifiedReason::NoPolicy),
            Self::Require {
                identity,
                requirement,
                ..
            } => match requirement.check(message) {
                Ok(facts) => match check_hardening(&facts) {
                    Ok(()) => CodeVerification::Verified(identity.clone()),
                    Err(reason) => CodeVerification::Unverified(reason),
                },
                Err(sys::ERR_SEC_CS_REQ_FAILED) => {
                    CodeVerification::Unverified(UnverifiedReason::RequirementNotSatisfied)
                }
                Err(sys::ERR_SEC_CS_UNSIGNED) => {
                    CodeVerification::Unverified(UnverifiedReason::Unsigned)
                }
                Err(status) => CodeVerification::Unverified(UnverifiedReason::Platform(status)),
            },
        }
    }
}

/// Where the transport listens.
#[derive(Debug)]
enum Endpoint {
    /// A Mach service that the launch daemon definition registers.
    MachService(String),
    /// An anonymous listener, for the tests of this module.
    #[cfg(test)]
    Anonymous,
}

/// The XPC transport.
#[derive(Debug)]
pub struct XpcTransport {
    endpoint: Endpoint,
    policy: PeerPolicy,
    /// The longest time for which a peer connection is kept with no
    /// complete request. [`PEER_IDLE_TIMEOUT`] outside the tests.
    idle_timeout: Duration,
    /// A requirement text that replaces the text of the policy, for the
    /// tests of this module.
    #[cfg(test)]
    requirement_override: Option<String>,
}

impl XpcTransport {
    /// Makes the transport of the Mach service `service`.
    ///
    /// The function registers nothing. [`Transport::serve`] asks the
    /// platform for the listener of the name, and the platform gives it
    /// only to the process that the launch daemon definition of the
    /// product started.
    pub fn mach_service(service: &str, policy: PeerPolicy) -> Self {
        Self {
            endpoint: Endpoint::MachService(service.to_owned()),
            policy,
            idle_timeout: PEER_IDLE_TIMEOUT,
            #[cfg(test)]
            requirement_override: None,
        }
    }

    fn verifier(&self) -> Result<Verifier, TransportError> {
        #[cfg(test)]
        if let (Some(text), Some(identity)) = (&self.requirement_override, self.policy.identity()) {
            return Verifier::with_text(identity.clone(), text);
        }
        Verifier::new(&self.policy)
    }

    /// Serves until the listener is invalid. `listening` gets the listener
    /// after it started.
    fn serve_with(
        self,
        handler: Arc<dyn RequestHandler>,
        listening: impl FnOnce(&sys::Connection),
    ) -> Result<(), TransportError> {
        let verifier: Arc<Verifier> = Arc::new(self.verifier()?);
        let queue: Arc<sys::Queue> =
            Arc::new(sys::Queue::serial(QUEUE_LABEL).ok_or(TransportError::Platform)?);
        let (service, listener): (String, sys::Connection) = match self.endpoint {
            Endpoint::MachService(service) => {
                let name: CString =
                    CString::new(service.as_str()).map_err(|_| TransportError::ServiceName)?;
                let listener: sys::Connection = sys::Connection::mach_listener(&name, &queue)
                    .ok_or(TransportError::Platform)?;
                // XPC also drops the request of a peer that does not
                // satisfy the requirement.
                if let Verifier::Require { text, .. } = verifier.as_ref() {
                    listener
                        .require_peer(text)
                        .map_err(|status| TransportError::Requirement { status })?;
                }
                (service, listener)
            }
            #[cfg(test)]
            Endpoint::Anonymous => (
                "anonymous".to_owned(),
                sys::Connection::anonymous_listener(&queue).ok_or(TransportError::Platform)?,
            ),
        };

        let (invalid, stopped) = sync_channel::<()>(1);
        let live: Arc<Mutex<ConnectionCounter>> = Arc::default();
        let limiter: Arc<Mutex<PenaltyLimiter>> = Arc::default();
        let peer_queue: Arc<sys::Queue> = Arc::clone(&queue);
        let idle_timeout: Duration = self.idle_timeout;
        listener.set_event_handler(&sys::handler_block(
            move |event: sys::Event<'_>| match event {
                sys::Event::Peer(peer) => {
                    let shared: Shared = Shared {
                        handler: Arc::clone(&handler),
                        verifier: Arc::clone(&verifier),
                        queue: Arc::clone(&peer_queue),
                        live: Arc::clone(&live),
                        limiter: Arc::clone(&limiter),
                        idle_timeout,
                    };
                    accept(&peer, shared);
                }
                sys::Event::Invalid => report_invalid(&invalid),
                sys::Event::Message(_) | sys::Event::Other => {}
            },
        ));
        listener.resume();
        listening(&listener);
        // The handler sends one value when the listener is invalid. A
        // closed channel means that XPC released the handler, which also
        // ends the listener.
        let _stopped: Result<(), std::sync::mpsc::RecvError> = stopped.recv();
        Err(TransportError::ListenerInvalid { service })
    }
}

impl Transport for XpcTransport {
    fn serve(self, handler: Arc<dyn RequestHandler>) -> Result<(), TransportError> {
        self.serve_with(handler, |_: &sys::Connection| {})
    }
}

fn report_invalid(invalid: &SyncSender<()>) {
    // A full channel has the one value that the receiver needs.
    let _sent: Result<(), std::sync::mpsc::TrySendError<()>> = invalid.try_send(());
}

/// What each peer connection of a transport shares.
struct Shared {
    handler: Arc<dyn RequestHandler>,
    verifier: Arc<Verifier>,
    queue: Arc<sys::Queue>,
    live: Arc<Mutex<ConnectionCounter>>,
    limiter: Arc<Mutex<PenaltyLimiter>>,
    idle_timeout: Duration,
}

/// Checks the idle time of a connection after `delay`: it cancels the
/// connection when it has had no complete request for its timeout, and
/// otherwise checks again when the timeout can end. The check ends when
/// the connection is invalid.
fn watch_idle(
    queue: &Arc<sys::Queue>,
    connection: &Arc<Mutex<Option<sys::Connection>>>,
    idle: &Arc<Mutex<IdleClock>>,
    delay: Duration,
) {
    let next_queue: Arc<sys::Queue> = Arc::clone(queue);
    let connection: Arc<Mutex<Option<sys::Connection>>> = Arc::clone(connection);
    let idle: Arc<Mutex<IdleClock>> = Arc::clone(idle);
    queue.after(delay, move || {
        // Also after a panic of a handler: the connection still ends.
        let live = connection.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(live) = live.as_ref() else {
            return;
        };
        // A poisoned clock cannot measure, so the connection ends.
        match idle
            .lock()
            .ok()
            .and_then(|idle| idle.remaining(Instant::now()))
        {
            Some(remaining) => watch_idle(&next_queue, &connection, &idle, remaining),
            None => live.cancel(),
        }
    });
}

/// Starts the handling of one new peer connection.
fn accept(peer: &sys::Connection, shared: Shared) {
    let Shared {
        handler,
        verifier,
        queue,
        live,
        limiter,
        idle_timeout,
    } = shared;
    // The platform recorded the values for the connection. The facts of
    // each message come from the audit token of that message, which must
    // agree with them.
    let recorded: ConnectionPeer =
        ConnectionPeer::new(peer.effective_uid(), peer.audit_session(), peer.pid());
    let effective_uid: u32 = recorded.effective_uid();
    let bound: Mutex<ConnectionPeer> = Mutex::new(recorded);
    // A counter that cannot count admits no connection.
    let counted: bool = live.lock().is_ok_and(|mut live| live.open(effective_uid));
    // The handler and the idle timer have a reference to the connection,
    // to reply and to cancel. The invalid event removes it, so the
    // connection and its handler do not keep each other, and the timer
    // ends.
    let connection: Arc<Mutex<Option<sys::Connection>>> = Arc::new(Mutex::new(Some(peer.clone())));
    let idle: Arc<Mutex<IdleClock>> =
        Arc::new(Mutex::new(IdleClock::new(Instant::now(), idle_timeout)));
    let handler_connection: Arc<Mutex<Option<sys::Connection>>> = Arc::clone(&connection);
    let handler_idle: Arc<Mutex<IdleClock>> = Arc::clone(&idle);

    peer.set_target_queue(&queue);
    peer.set_event_handler(&sys::handler_block(
        move |event: sys::Event<'_>| match event {
            sys::Event::Message(message) => {
                let Ok(connection) = handler_connection.lock() else {
                    return;
                };
                let Some(connection) = connection.as_ref() else {
                    return;
                };
                let now: Instant = Instant::now();
                // A poisoned limiter cannot count, so it permits nothing.
                let permitted: bool = limiter
                    .lock()
                    .is_ok_and(|mut limiter| limiter.permits(effective_uid, now));
                if !permitted {
                    // No reply: the peer gets the error of a closed
                    // connection.
                    connection.cancel();
                    return;
                }
                let token: Option<AuditToken> = message.audit_token().map(AuditToken::from_words);
                // A poisoned binding cannot compare, so it admits nothing.
                let admission: Option<MessageAdmission> =
                    bound.lock().ok().map(|mut bound| bound.admit(token));
                let Some(MessageAdmission::Admitted(sender)) = admission else {
                    // The message is not one of the peer that the
                    // connection has: the refusal of a peer that is not
                    // verified, with no code identity check and no
                    // decoding, then the end of the connection. The
                    // transport counts the one penalty itself.
                    let refusal: Reply = handler.peer_unverified();
                    if let Some(mut answer) = message.create_reply() {
                        answer.set_data(RESPONSE_KEY, &refusal.payload);
                        connection.send(&answer);
                    }
                    // After the send of the refusal: a cancellation can
                    // drop a reply that XPC has not sent yet.
                    connection.cancel_after_sends();
                    if let Ok(mut limiter) = limiter.lock() {
                        limiter.penalize(effective_uid, now);
                    }
                    return;
                };
                let facts: PeerFacts = PeerFacts::from_platform(
                    verifier.verify(message),
                    Some(sender.effective_uid),
                    Some(i64::from(sender.audit_session)),
                );
                let reply: Reply = match request_bytes(message) {
                    Some(bytes) => handler.handle(&facts, bytes),
                    None => handler.malformed_frame(),
                };
                if let Some(mut answer) = message.create_reply() {
                    answer.set_data(RESPONSE_KEY, &reply.payload);
                    connection.send(&answer);
                }
                if reply.penalized {
                    if let Ok(mut limiter) = limiter.lock() {
                        limiter.penalize(effective_uid, now);
                    }
                } else if let Ok(mut idle) = handler_idle.lock() {
                    idle.complete_request(Instant::now());
                }
            }
            sys::Event::Invalid => {
                if counted && let Ok(mut live) = live.lock() {
                    live.close(effective_uid);
                }
                // Also after a panic of this handler: the connection and
                // its handler must not keep each other.
                *handler_connection
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
            }
            sys::Event::Peer(_) | sys::Event::Other => {}
        },
    ));
    peer.resume();
    if counted {
        watch_idle(&queue, &connection, &idle, idle_timeout);
    } else {
        peer.cancel();
    }
}

/// The bytes of the request in a request frame. `None` when the message is
/// not a request frame.
fn request_bytes(message: sys::Message<'_>) -> Option<&[u8]> {
    if message.entry_count() != 1 {
        return None;
    }
    message
        .data(REQUEST_KEY)
        .filter(|bytes: &&[u8]| bytes.len() <= MAX_ENCODED_REQUEST_BYTES)
}
