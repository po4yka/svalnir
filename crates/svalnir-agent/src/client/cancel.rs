//! The cancel of an operation through the request queue, with the stop
//! fence as the fallback, as both clients do it.
//!
//! Owning specification: `docs/INTERFACES.md` section 4 (owner decisions
//! of 2026-12-02 for the stop and the cancel) and section 12. The client
//! writes a `Cancel` request to the queue of the journal and waits for the
//! agent. When the agent does not answer in the wait, when the queue cannot
//! be read after the write, when the request cannot be queued, or when the
//! agent completes it with a result of a different kind, the client writes
//! the stop fence of the operation in the journal itself. The executor
//! dispatches no further step after it reads the fence. A rejection of the
//! agent is the answer, and the client then writes nothing more.

use std::time::Duration;

use svalnir_core::action::{ActionError, StopFence};
use svalnir_core::id::{OperationId, RequestId};

use super::{WaitError, wait_for_completion};
use crate::journal::{
    OperationJournal, OperationJournalError, QueuedRequest, RequestBody, RequestCompletion,
};

/// How long a client waits for the agent to serve a cancel request before
/// it writes the stop fence itself. Both clients use it (owner decision of
/// 2026-12-02).
pub const CANCEL_WAIT: Duration = Duration::from_secs(10);

/// Why the client wrote the stop fence itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceCause {
    /// The agent did not serve the request in the wait, or it stopped. The
    /// request stays in the queue.
    NotServed,
    /// The queue could not be read after the request was written. The
    /// request stays in the queue.
    Unreadable,
    /// The request was not written to the queue: the queue is full, or the
    /// journal is at its size limit.
    NotQueued,
    /// The agent completed the request with a result of a different kind.
    Unexpected,
}

impl FenceCause {
    /// Whether the cancel request of the client is in the queue, so the
    /// agent can still serve it.
    #[must_use]
    pub const fn request_queued(self) -> bool {
        !matches!(self, Self::NotQueued)
    }
}

/// What a cancel through the queue gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The agent served the request and recorded the stop with this fence.
    Served(StopFence),
    /// The client wrote the durable stop fence for this cause.
    FenceWritten(FenceCause),
}

/// Why a cancel through the queue is not in effect.
#[derive(Debug)]
pub enum CancelError {
    /// The agent rejected the request. Nothing was written for it.
    Rejected(Box<ActionError>),
    /// The client had to write the stop fence, and the write failed.
    FenceNotWritten {
        /// The cause of the fence write.
        cause: FenceCause,
        /// The failure of the write.
        error: OperationJournalError,
    },
}

/// Writes `request`, a `Cancel` request of `operation_id`, to the queue of
/// `journal`, waits at most `wait` for the agent, and writes the stop fence
/// itself when the agent does not serve the request.
///
/// The caller checks first that an agent holds the coordinator lock of
/// `journal_path`. With no agent, a client that can write the fence writes
/// it with no request, and a client that cannot refuses the cancel.
///
/// # Errors
///
/// Returns [`CancelError::Rejected`] for a rejection of the agent, and
/// [`CancelError::FenceNotWritten`] when the client had to write the stop
/// fence and the journal did not take it.
pub fn cancel_through_queue(
    journal: &mut OperationJournal,
    journal_path: &std::path::Path,
    operation_id: &OperationId,
    request: &QueuedRequest,
    wait: Duration,
) -> Result<CancelOutcome, CancelError> {
    debug_assert!(matches!(
        &request.body,
        RequestBody::Cancel { operation_id: id } if id == operation_id
    ));
    let cause: FenceCause = if journal.enqueue_request(request).is_err() {
        // A request that is not in the queue is no reason to leave the
        // cancel out of effect.
        FenceCause::NotQueued
    } else {
        let request_id: &RequestId = &request.request_id;
        match wait_for_completion(journal, journal_path, request_id, wait) {
            Ok(RequestCompletion::Stopped { fence }) => return Ok(CancelOutcome::Served(fence)),
            Ok(RequestCompletion::Rejected { error }) => {
                return Err(CancelError::Rejected(Box::new(error)));
            }
            Ok(_) => FenceCause::Unexpected,
            // The request stays in the queue. The client writes the fence,
            // so the cancel does not depend on the agent.
            Err(WaitError::Pending | WaitError::CoordinatorStopped) => FenceCause::NotServed,
            Err(WaitError::Journal(_)) => FenceCause::Unreadable,
        }
    };
    journal
        .try_set_stop_fence(operation_id)
        .map_err(|error| CancelError::FenceNotWritten { cause, error })?;
    Ok(CancelOutcome::FenceWritten(cause))
}
