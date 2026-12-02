//! Fault points of the crash-boundary tests (`docs/VALIDATION.md`
//! section 7, VAL-07).
//!
//! A fault point is a place in the production code of the coordinator, of
//! the process executor, and of the journal at which a test process ends
//! itself with `SIGKILL`. A test starts the test binary again as a child,
//! sets `FAULT_POINT_VARIABLE` to the name of one point, and then starts a
//! new executor lifetime on the journal that the child left. `SIGKILL`
//! gives no destructor, no clean close of the database, and no crash
//! report.
//!
//! Only a debug build with the feature `test-support` has a fault point.
//! In each other build, `fault_point!` expands to nothing, and this
//! module has no item: the enumeration, the variable name, and the code
//! that reads the variable are not compiled. The artifact test
//! (`scripts/check-artifacts.sh`) refuses a release executable that has
//! the text `SVALNIR_TEST_` of the variable or the name of a point.
//!
//! A process exit at a fault point is not a power failure. It does not show
//! the durability of a commit on the storage.

/// Ends the process at the named `FaultPoint` when the test of this
/// process armed that point. In a build without fault points, it expands
/// to nothing.
///
/// With a condition, the point is reached only when the condition is true.
/// A build without fault points does not evaluate the condition.
macro_rules! fault_point {
    ($point:ident) => {
        #[cfg(all(feature = "test-support", debug_assertions))]
        $crate::fault::reach($crate::fault::FaultPoint::$point);
    };
    ($point:ident if $condition:expr) => {
        #[cfg(all(feature = "test-support", debug_assertions))]
        if $condition {
            $crate::fault::reach($crate::fault::FaultPoint::$point);
        }
    };
}
pub(crate) use fault_point;

/// The environment variable that names the armed fault point of a test
/// process. Only a debug build with the feature `test-support` reads it.
#[cfg(all(feature = "test-support", debug_assertions))]
pub const FAULT_POINT_VARIABLE: &str = "SVALNIR_TEST_FAULT_POINT";

/// A boundary of the crash-boundary matrix at which a test process can
/// end.
#[cfg(all(feature = "test-support", debug_assertions))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// Before the journal call that commits the intent of a step.
    BeforeIntent,
    /// After the intent of a step is committed, before its dispatch
    /// consumption.
    AfterIntent,
    /// After the dispatch consumption of a step is committed, before the
    /// executor call.
    AfterConsume,
    /// In the process executor: after the `kill` call delivered its
    /// signal, before the executor returns.
    AfterSignal,
    /// Before the journal call that records the settled result of a step.
    BeforeStepResult,
    /// Before the journal call that writes the final record of the
    /// operation.
    BeforeOperationResult,
    /// After the volatile record consumed the dispatch of a step of the
    /// critical-memory exception, before the executor call.
    AfterVolatileConsume,
    /// In the write of the authority record: the new record is written in
    /// the transaction, and the transaction is not committed.
    AuthorityBeforeCommit,
    /// After the transaction of the authority record is committed, before
    /// the writer has the result.
    AuthorityAfterCommit,
}

#[cfg(all(feature = "test-support", debug_assertions))]
impl FaultPoint {
    /// Each fault point.
    pub const ALL: [Self; 9] = [
        Self::BeforeIntent,
        Self::AfterIntent,
        Self::AfterConsume,
        Self::AfterSignal,
        Self::BeforeStepResult,
        Self::BeforeOperationResult,
        Self::AfterVolatileConsume,
        Self::AuthorityBeforeCommit,
        Self::AuthorityAfterCommit,
    ];

    /// The name of the point in [`FAULT_POINT_VARIABLE`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BeforeIntent => "before_intent",
            Self::AfterIntent => "after_intent",
            Self::AfterConsume => "after_consume",
            Self::AfterSignal => "after_signal",
            Self::BeforeStepResult => "before_step_result",
            Self::BeforeOperationResult => "before_operation_result",
            Self::AfterVolatileConsume => "after_volatile_consume",
            Self::AuthorityBeforeCommit => "authority_before_commit",
            Self::AuthorityAfterCommit => "authority_after_commit",
        }
    }
}

/// The armed point of this process: read one time from
/// [`FAULT_POINT_VARIABLE`]. A name that is not a point arms nothing.
#[cfg(all(feature = "test-support", debug_assertions))]
fn armed() -> Option<FaultPoint> {
    static ARMED: std::sync::OnceLock<Option<FaultPoint>> = std::sync::OnceLock::new();
    *ARMED.get_or_init(|| {
        let name = std::env::var(FAULT_POINT_VARIABLE).ok()?;
        FaultPoint::ALL
            .into_iter()
            .find(|point| point.name() == name)
    })
}

/// Ends this process with `SIGKILL` when `point` is its armed point. In
/// each other process it does nothing.
#[cfg(all(feature = "test-support", debug_assertions))]
pub fn reach(point: FaultPoint) {
    if armed() != Some(point) {
        return;
    }
    // `std::process::id` always gives a value in the range of `pid_t`.
    let Ok(pid) = libc::pid_t::try_from(std::process::id()) else {
        return;
    };
    // SAFETY: `kill` takes two integers by value and keeps no pointer. The
    // PID of this process addresses only this process.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    // The kernel delivers the signal before the return to user code; this
    // loop is not reached.
    loop {
        std::thread::park();
    }
}

#[cfg(all(test, feature = "test-support", debug_assertions))]
mod tests {
    use super::FaultPoint;

    #[test]
    fn each_fault_point_has_its_own_name() {
        for (index, point) in FaultPoint::ALL.iter().enumerate() {
            assert!(
                FaultPoint::ALL[..index]
                    .iter()
                    .all(|other| other.name() != point.name()),
                "{point:?}"
            );
        }
    }

    #[test]
    fn a_point_that_is_not_armed_returns() {
        // The test process sets no fault point.
        assert!(std::env::var_os(super::FAULT_POINT_VARIABLE).is_none());
        for point in FaultPoint::ALL {
            super::reach(point);
        }
    }
}
