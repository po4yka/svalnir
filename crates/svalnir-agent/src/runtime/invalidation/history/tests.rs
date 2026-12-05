use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

use super::read_history;
use crate::platform::fsevents::{EventBatch, EventStream, RawEvent, WatchError, flags};
use crate::scan::{CancellationToken, FullScanReason};

#[derive(Debug, Default)]
struct RecordedHistory {
    batches: VecDeque<EventBatch>,
    started: Option<(Vec<PathBuf>, u64)>,
    stopped: bool,
    refuse: bool,
}

impl EventStream for RecordedHistory {
    fn start(&mut self, _roots: &[PathBuf]) -> Result<(), WatchError> {
        Err(WatchError::Unsupported)
    }

    fn start_history(&mut self, roots: &[PathBuf], since: u64) -> Result<(), WatchError> {
        if self.refuse {
            return Err(WatchError::Refused("test"));
        }
        self.started = Some((roots.to_vec(), since));
        Ok(())
    }

    fn stop(&mut self) {
        self.stopped = true;
    }

    fn drain(&mut self) -> EventBatch {
        self.batches.pop_front().unwrap_or_default()
    }
}

fn event(path: &str, flags: u32, id: u64) -> RawEvent {
    RawEvent {
        path: PathBuf::from(path),
        flags,
        id,
    }
}

fn history(events: Vec<RawEvent>) -> RecordedHistory {
    RecordedHistory {
        batches: VecDeque::from([EventBatch {
            events,
            lost: false,
        }]),
        ..RecordedHistory::default()
    }
}

fn read(stream: &mut RecordedHistory) -> Result<BTreeSet<Vec<u8>>, FullScanReason> {
    read_history(
        stream,
        b"/nonexistent-svalnir-root/",
        41,
        Duration::ZERO,
        &CancellationToken::new(),
    )
}

#[test]
fn the_history_gives_the_changed_directories_below_the_root() {
    let mut stream = history(vec![
        event("/nonexistent-svalnir-root/a/b", 0, 42),
        event("/nonexistent-svalnir-root", 0, 43),
        event("/elsewhere/c", 0, 44),
        event("", flags::HISTORY_DONE, 45),
        event("/nonexistent-svalnir-root/after", 0, 46),
    ]);
    let changed = read(&mut stream).unwrap();
    assert_eq!(
        changed,
        BTreeSet::from([
            b"/nonexistent-svalnir-root".to_vec(),
            b"/nonexistent-svalnir-root/a/b".to_vec(),
        ])
    );
    assert_eq!(
        stream.started,
        Some((vec![PathBuf::from("/nonexistent-svalnir-root/")], 41))
    );
    assert!(stream.stopped);
}

#[test]
fn a_lost_or_coalesced_event_gives_a_full_scan() {
    let cases: [(u32, FullScanReason); 7] = [
        (
            flags::MUST_SCAN_SUBDIRS,
            FullScanReason::MustScanSubdirectories,
        ),
        (flags::USER_DROPPED, FullScanReason::EventsDropped),
        (flags::KERNEL_DROPPED, FullScanReason::EventsDropped),
        (flags::EVENT_IDS_WRAPPED, FullScanReason::EventIdsWrapped),
        (flags::ROOT_CHANGED, FullScanReason::RootChanged),
        (flags::MOUNT, FullScanReason::Mount),
        (flags::UNMOUNT, FullScanReason::Unmount),
    ];
    for (flag, reason) in cases {
        let mut stream = history(vec![
            event("/nonexistent-svalnir-root/a", flag, 42),
            event("", flags::HISTORY_DONE, 45),
        ]);
        assert_eq!(read(&mut stream), Err(reason));
        assert!(stream.stopped);
    }
    let mut stream = history(vec![
        event("/nonexistent-svalnir-root/a", 0, 50),
        event("/nonexistent-svalnir-root/b", 0, 49),
    ]);
    assert_eq!(read(&mut stream), Err(FullScanReason::EventIdsWrapped));
    let mut stream = RecordedHistory {
        batches: VecDeque::from([EventBatch {
            events: Vec::new(),
            lost: true,
        }]),
        ..RecordedHistory::default()
    };
    assert_eq!(read(&mut stream), Err(FullScanReason::EventsLost));
}

#[test]
fn no_end_of_the_history_refusal_and_cancellation_give_a_full_scan() {
    let mut stream = history(vec![event("/nonexistent-svalnir-root/a", 0, 42)]);
    assert_eq!(read(&mut stream), Err(FullScanReason::HistoryTimeout));
    let mut stream = RecordedHistory {
        refuse: true,
        ..RecordedHistory::default()
    };
    assert_eq!(read(&mut stream), Err(FullScanReason::HistoryUnavailable));
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut stream = history(vec![event("", flags::HISTORY_DONE, 45)]);
    assert_eq!(
        read_history(&mut stream, b"/r", 1, Duration::from_secs(5), &cancel),
        Err(FullScanReason::Cancelled)
    );
}

#[test]
fn too_many_changed_directories_give_a_full_scan() {
    let events: Vec<RawEvent> = (0..=super::MAX_CHANGED_DIRECTORIES)
        .map(|index| event(&format!("/nonexistent-svalnir-root/{index}"), 0, 100))
        .collect();
    let mut stream = history(events);
    assert_eq!(read(&mut stream), Err(FullScanReason::TooManyChanges));
}
