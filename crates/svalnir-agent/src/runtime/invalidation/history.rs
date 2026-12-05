use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{ReconcileReason, local_reason};
use crate::platform::fsevents::{EventStream, RawEvent, flags};
use crate::scan::{CancellationToken, FullScanReason};

pub const MAX_CHANGED_DIRECTORIES: usize = 100_000;

pub const HISTORY_TIMEOUT: Duration = Duration::from_secs(30);

const POLL_INTERVAL: Duration = Duration::from_millis(50);

fn trimmed(path: &[u8]) -> &[u8] {
    let mut end: usize = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

fn below(path: &[u8], directory: &[u8]) -> Option<usize> {
    if path == directory {
        return Some(directory.len());
    }
    let rest: &[u8] = path.strip_prefix(directory)?;
    (directory.ends_with(b"/") || rest.first() == Some(&b'/')).then_some(directory.len())
}

const fn full_reason(reason: ReconcileReason) -> FullScanReason {
    match reason {
        ReconcileReason::MustScanSubdirectories => FullScanReason::MustScanSubdirectories,
        ReconcileReason::EventsDropped => FullScanReason::EventsDropped,
        ReconcileReason::EventIdsWrapped => FullScanReason::EventIdsWrapped,
        ReconcileReason::RootChanged => FullScanReason::RootChanged,
        ReconcileReason::Mount => FullScanReason::Mount,
        ReconcileReason::Unmount => FullScanReason::Unmount,
        ReconcileReason::Unattributed
        | ReconcileReason::EventsLost
        | ReconcileReason::RegionLimit => FullScanReason::EventsLost,
    }
}

struct RootPaths {
    given: Vec<u8>,
    resolved: Option<Vec<u8>>,
}

impl RootPaths {
    fn new(root: &[u8]) -> Self {
        let given: Vec<u8> = trimmed(root).to_vec();
        let resolved: Option<Vec<u8>> = std::fs::canonicalize(OsStr::from_bytes(root))
            .ok()
            .map(|path| path.into_os_string().into_vec())
            .filter(|resolved| resolved.as_slice() != given.as_slice());
        Self { given, resolved }
    }

    fn inside(&self, path: &[u8]) -> Option<Vec<u8>> {
        let path: &[u8] = trimmed(path);
        if let Some(resolved) = &self.resolved
            && let Some(split) = below(path, resolved)
        {
            let mut inside: Vec<u8> = self.given.clone();
            inside.extend_from_slice(&path[split..]);
            return Some(inside);
        }
        below(path, &self.given).map(|_| path.to_vec())
    }
}

#[derive(Default)]
struct History {
    changed: BTreeSet<Vec<u8>>,
    last_id: Option<u64>,
    done: bool,
}

impl History {
    fn read(&mut self, root: &RootPaths, event: &RawEvent) -> Result<(), FullScanReason> {
        if self.done {
            return Ok(());
        }
        if event.flags & flags::HISTORY_DONE != 0 {
            self.done = true;
            return Ok(());
        }
        if event.flags & (flags::USER_DROPPED | flags::KERNEL_DROPPED) != 0 {
            return Err(FullScanReason::EventsDropped);
        }
        let went_back: bool = event.id != 0 && self.last_id.is_some_and(|last| event.id < last);
        if event.flags & flags::EVENT_IDS_WRAPPED != 0 || went_back {
            return Err(FullScanReason::EventIdsWrapped);
        }
        if event.id != 0 {
            self.last_id = Some(event.id);
        }
        if let Some(reason) = local_reason(event.flags) {
            return Err(full_reason(reason));
        }
        if let Some(path) = root.inside(event.path.as_os_str().as_bytes()) {
            self.changed.insert(path);
        }
        if self.changed.len() > MAX_CHANGED_DIRECTORIES {
            return Err(FullScanReason::TooManyChanges);
        }
        Ok(())
    }
}

fn collect(
    stream: &mut dyn EventStream,
    root: &RootPaths,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<BTreeSet<Vec<u8>>, FullScanReason> {
    let deadline: Instant = Instant::now() + timeout;
    let mut history = History::default();
    loop {
        if cancel.is_cancelled() {
            return Err(FullScanReason::Cancelled);
        }
        let batch = stream.drain();
        if batch.lost {
            return Err(FullScanReason::EventsLost);
        }
        for event in &batch.events {
            history.read(root, event)?;
        }
        if history.done {
            return Ok(history.changed);
        }
        if Instant::now() >= deadline {
            return Err(FullScanReason::HistoryTimeout);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

pub fn read_history(
    stream: &mut dyn EventStream,
    root: &[u8],
    since: u64,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<BTreeSet<Vec<u8>>, FullScanReason> {
    let paths = RootPaths::new(root);
    stream
        .start_history(&[PathBuf::from(OsStr::from_bytes(root))], since)
        .map_err(|_| FullScanReason::HistoryUnavailable)?;
    let outcome = collect(stream, &paths, timeout, cancel);
    stream.stop();
    outcome
}

#[cfg(test)]
mod tests;
