//! The read of the records of the earlier lifetime at the start.

use super::{Bench, TestClock, validated_registry};
use crate::controller::{ControllerState, Guard};
use crate::journal::{AgentRecord, OperationJournalError, StoredAgentRecord};
use crate::runtime::DriverError;
use crate::runtime::driver::{RecordRead, Restored, read_outcome};
use crate::runtime::start_failure::StartFailureReason;

fn busy() -> OperationJournalError {
    OperationJournalError::Busy(rusqlite::Error::InvalidQuery)
}

/// A read that failed gives an error, and no statement about the record.
#[test]
fn a_read_that_failed_is_no_unreadable_record() {
    let failed: Result<Option<StoredAgentRecord<ControllerState>>, OperationJournalError> =
        Err(busy());
    assert!(matches!(
        read_outcome(failed),
        Err(OperationJournalError::Busy(_))
    ));
    let io: Result<Option<StoredAgentRecord<ControllerState>>, OperationJournalError> =
        Err(OperationJournalError::Io(rusqlite::Error::InvalidQuery));
    assert!(read_outcome(io).is_err());
    let absent: Result<Option<StoredAgentRecord<ControllerState>>, OperationJournalError> =
        Ok(None);
    assert!(matches!(read_outcome(absent), Ok(RecordRead::Absent)));
}

/// The start error of a failed read is transient: the service manager
/// starts the agent again.
#[test]
fn a_failed_read_of_a_record_is_a_transient_start_error() {
    assert_eq!(
        StartFailureReason::of_driver(&DriverError::Records(busy())),
        None
    );
}

/// A record that is present and cannot be decoded still holds each guard
/// until recovery, and the new records replace it.
#[test]
fn a_record_that_cannot_be_decoded_holds_each_guard_until_recovery() {
    let clock = TestClock::fixed();
    let bench = Bench::new(clock.clone(), validated_registry());
    let mut records = bench.journal();
    let reading = clock.reading();
    records
        .put_agent_record(AgentRecord::Controller, &"not a state", None, reading.wall)
        .unwrap();
    let read: OperationJournalError = records
        .agent_record::<ControllerState>(AgentRecord::Controller)
        .unwrap_err();
    assert!(matches!(read, OperationJournalError::Decode { .. }));

    let restored: Restored = Restored::read(&mut records, &reading).unwrap();
    assert_eq!(
        restored.state.held_until_recovery,
        vec![Guard::Memory, Guard::Disk]
    );
    // The journal has the new record now.
    assert!(
        records
            .agent_record::<ControllerState>(AgentRecord::Controller)
            .unwrap()
            .is_some()
    );
}
