use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

use super::*;
use crate::controller::tests::support::config;

fn configure(scheduler: &mut Scheduled, now: i64) {
    let settings = config(&[(
        "schema_version = 1",
        "schema_version = 1\n[scan]\nscheduled_root='~/builds'\ninspection_interval='1h'",
    )]);
    for task in TASKS {
        task.configure(&mut scheduler.status, Some(settings.scan()), now);
    }
}

#[test]
fn an_interrupted_scan_keeps_its_deadline_and_the_inspection_has_its_own_interval() {
    let directory = tempfile::tempdir().unwrap();
    let mut scheduler = Scheduled::new(directory.path());
    configure(&mut scheduler, 100);
    assert!(scheduler.reserve(Task::Scan, 100, None));
    let first = storage_schedule::read(directory.path()).unwrap().unwrap();
    let scan = first.scan.unwrap();
    assert_eq!(scan.last_attempt, Some(100));
    assert_eq!(scan.last_success, None);
    assert_eq!(scan.next_due, 86_500);
    assert!(scan.running);
    assert_eq!(first.inspection.unwrap().last_attempt, None);
    assert!(scheduler.reserve(Task::Inspection, 102, None));
    drop(scheduler);
    let mut restored = Scheduled::new(directory.path());
    let saved = storage_schedule::read(directory.path()).unwrap().unwrap();
    assert_eq!(
        saved.scan.as_ref().unwrap().reason.as_deref(),
        Some(STOPPED)
    );
    assert!(!saved.scan.unwrap().running);
    assert_eq!(saved.inspection.unwrap().next_due, 3702);
    assert!(!restored.reserve(Task::Scan, 99, None));
    assert!(!restored.reserve(Task::Scan, 700, None));
    assert!(restored.reserve(Task::Inspection, 3702, None));
    assert!(!restored.reserve(Task::Scan, 86_499, None));
    assert!(restored.reserve(Task::Scan, 86_500, None));
}

#[test]
fn skipped_work_keeps_the_due_time_and_a_new_root_has_a_new_history() {
    let directory = tempfile::tempdir().unwrap();
    let mut scheduler = Scheduled::new(directory.path());
    configure(&mut scheduler, 500);
    assert!(!scheduler.reserve(Task::Scan, 501, Some("The agent is paused.")));
    assert!(scheduler.flush());
    let mut restored = Scheduled::new(directory.path());
    let scan = restored.status.scan.as_ref().unwrap();
    assert_eq!(scan.next_due, 500);
    assert_eq!(scan.last_attempt, None);
    assert_eq!(scan.reason.as_deref(), Some("The agent is paused."));
    assert!(restored.reserve(Task::Scan, 502, None));
    let other = config(&[(
        "schema_version = 1",
        "schema_version = 1\n[scan]\nscheduled_root='~/other'",
    )]);
    Task::Scan.configure(&mut restored.status, Some(other.scan()), 503);
    let scan = restored.status.scan.as_ref().unwrap();
    assert_eq!(scan.root.as_deref(), Some("~/other"));
    assert_eq!(scan.next_due, 503);
    assert_eq!(scan.last_attempt, None);
    assert_eq!(scan.last_success, None);
    Task::Scan.configure(&mut restored.status, None, 504);
    assert!(restored.status.scan.is_none());
}

#[test]
fn an_attempt_requires_a_private_durable_record_and_a_failed_write_does_not_spend_it() {
    let directory = tempfile::tempdir().unwrap();
    let mut scheduler = Scheduled::new(directory.path());
    configure(&mut scheduler, 100);
    let record = directory.path().join(storage_schedule::FILE_NAME);
    fs::create_dir(&record).unwrap();
    assert!(!scheduler.reserve(Task::Scan, 100, None));
    assert!(scheduler.failed());
    assert_eq!(scheduler.status.scan.as_ref().unwrap().last_attempt, None);
    fs::remove_dir(&record).unwrap();
    assert!(scheduler.reserve(Task::Scan, 101, None));
    assert_eq!(
        fs::metadata(&record).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let link = directory.path().join("other");
    fs::rename(&record, &link).unwrap();
    symlink(&link, &record).unwrap();
    assert!(storage_schedule::read(directory.path()).is_err());
    assert!(Scheduled::new(directory.path()).failed());
    fs::remove_file(&record).unwrap();
    fs::write(&record, b"{").unwrap();
    assert!(storage_schedule::read(directory.path()).is_err());
    fs::write(&record, vec![0_u8; 16 * 1024 + 1]).unwrap();
    assert_eq!(
        storage_schedule::read(directory.path()).unwrap_err().kind(),
        std::io::ErrorKind::FileTooLarge
    );
}

#[test]
fn a_long_scan_outlives_the_inspection_budget_and_stops_under_pressure() {
    let directory = tempfile::tempdir().unwrap();
    let mut scheduler = Scheduled::new(directory.path());
    let receive = start_both_tasks(&mut scheduler);
    let at = |seconds: u64| MonotonicNanos::new(seconds * 1_000_000_000_u64);
    assert!(!scheduler.check_running(Task::Inspection, at(299), Some(1), None));
    assert!(scheduler.check_running(Task::Inspection, at(300), Some(1), None));
    assert_eq!(
        receive.recv_timeout(Duration::from_secs(2)).unwrap(),
        Task::Inspection
    );
    assert!(!scheduler.check_running(Task::Scan, at(1799), Some(1), None));
    assert!(scheduler.status.scan.as_ref().unwrap().running);
    let pressure = "Memory pressure is high or unknown.";
    assert!(scheduler.check_running(Task::Scan, at(1799), Some(1), Some(pressure)));
    assert_eq!(
        receive.recv_timeout(Duration::from_secs(2)).unwrap(),
        Task::Scan
    );
    scheduler.stop();
    let saved = storage_schedule::read(directory.path()).unwrap().unwrap();
    let scan = saved.scan.unwrap();
    assert_eq!(scan.reason.as_deref(), Some(pressure));
    assert_eq!(scan.next_due, 86_410);
    assert_eq!(scan.last_success, None);
    assert_eq!(saved.inspection.unwrap().reason.as_deref(), Some(DEADLINE));
}

fn start_both_tasks(scheduler: &mut Scheduled) -> std::sync::mpsc::Receiver<Task> {
    configure(scheduler, 10);
    let (send, receive) = std::sync::mpsc::channel();
    for kind in TASKS {
        assert!(scheduler.reserve(kind, 10, None));
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let send = send.clone();
        let handle = std::thread::spawn(move || {
            while !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(1));
            }
            send.send(kind).unwrap();
            Err("Cancelled")
        });
        scheduler.running[kind as usize] = Some(Running {
            handle,
            cancel,
            revision: Some(1),
            start: MonotonicNanos::new(0),
        });
    }
    receive
}

#[test]
fn a_wake_or_permission_change_interrupts_both_tasks_and_preserves_their_deadlines() {
    let directory = tempfile::tempdir().unwrap();
    let mut scheduler = Scheduled::new(directory.path());
    let receive = start_both_tasks(&mut scheduler);
    let reason = "The host woke during the task.";
    scheduler.interrupt_all(reason);
    let first = receive.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = receive.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_ne!(first, second);
    scheduler.stop();
    let mut restored = Scheduled::new(directory.path());
    for kind in TASKS {
        let task = kind.slot(&mut restored.status).as_ref().unwrap();
        assert!(!task.running);
        assert!(!task.failed);
        assert_eq!(task.reason.as_deref(), Some(reason));
        assert_eq!(task.last_attempt, Some(10));
        assert_eq!(task.last_success, None);
        let deadline = 10 + task.interval_seconds;
        assert_eq!(task.next_due, deadline);
        assert!(!restored.reserve(kind, deadline - 1, None));
        assert!(restored.reserve(kind, deadline, None));
    }
}
