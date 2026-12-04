#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepReconciliation {
    Recorded,
    NotRecorded,
    Inspected,
}

impl StepReconciliation {
    #[must_use]
    pub const fn is_complete(self) -> bool {
        !matches!(self, Self::NotRecorded)
    }
}

#[cfg(test)]
mod tests {
    use super::StepReconciliation;

    #[test]
    fn only_a_failed_write_keeps_the_reconciliation_pending() {
        assert!(StepReconciliation::Recorded.is_complete());
        assert!(StepReconciliation::Inspected.is_complete());
        assert!(!StepReconciliation::NotRecorded.is_complete());
    }
}
