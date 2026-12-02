//! The approval queue of the Cleanup section (`DESIGN.md` §7, "Approval
//! queue"; backlog task `CLN-09`): one sealed plan for each selected rule,
//! made one after the other on a background thread, each with its own
//! decision. Nothing is applied as a group. The model is pure.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::SystemTime;

use svalnir_agent::scan::CancellationToken;

use super::ActionState;
use super::cleanup::{CleanupProposal, PlanKind};

/// The state of one row of the queue.
#[derive(Debug, Clone)]
pub enum QueueRowState {
    /// The plan is not made yet.
    Waiting,
    /// The plan is made now.
    Preparing,
    /// The plan is ready for its decision.
    Ready(Arc<CleanupProposal>),
    /// No plan was made: the reason.
    Failed(ActionState),
    /// The user applied the plan: its request is in the queue of the
    /// journal.
    Sent,
    /// The user dismissed the plan. It is not recorded.
    Dismissed,
}

/// One row: one rule and its plan.
#[derive(Debug, Clone)]
pub struct QueueRow {
    /// The rule.
    pub rule: String,
    /// The plan of the rule.
    pub kind: PlanKind,
    /// The state.
    pub state: QueueRowState,
}

/// The rank of the risk of a plan: a permanent removal first, then a
/// command of the producer, then a move to the Trash.
const fn risk(kind: PlanKind) -> u8 {
    match kind {
        PlanKind::Evict => 0,
        PlanKind::Owner => 1,
        PlanKind::Trash | PlanKind::Worktree => 2,
    }
}

/// The queue of plans that wait for a decision, and the selection of the
/// rules that it makes plans of.
#[derive(Debug, Default)]
pub struct CleanupQueue {
    /// The rules that the user selected for the queue.
    pub selection: BTreeSet<String>,
    rows: Vec<QueueRow>,
    /// The number of the latest queue. A result of an earlier queue is not
    /// kept.
    run: u64,
    /// The cancellation of the preparation of the latest queue.
    cancel: Option<CancellationToken>,
    /// Whether a background task makes the plans now.
    preparing: bool,
}

impl CleanupQueue {
    /// Selects `rule` when it is not selected, and the reverse.
    pub fn toggle(&mut self, rule: &str) {
        if !self.selection.remove(rule) {
            self.selection.insert(rule.to_owned());
        }
    }

    /// Whether the queue dialog is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        !self.rows.is_empty()
    }

    /// Opens the queue with one waiting row for each rule of `rules`, in
    /// their sequence, and cancels an earlier queue. Gives the number of the
    /// queue.
    pub fn open(&mut self, rules: Vec<(String, PlanKind)>) -> u64 {
        self.close();
        self.run = self.run.wrapping_add(1);
        self.cancel = Some(CancellationToken::new());
        self.rows = rules
            .into_iter()
            .map(|(rule, kind)| QueueRow {
                rule,
                kind,
                state: QueueRowState::Waiting,
            })
            .collect();
        self.run
    }

    /// Closes the queue: the preparation that runs is cancelled, and no
    /// plan is recorded.
    pub fn close(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.rows.clear();
        self.preparing = false;
    }

    /// The rows, the highest risk first; rows of one risk keep their
    /// sequence.
    #[must_use]
    pub fn rows(&self) -> Vec<(usize, &QueueRow)> {
        let mut rows: Vec<(usize, &QueueRow)> = self.rows.iter().enumerate().collect();
        rows.sort_by_key(|(_, row)| risk(row.kind));
        rows
    }

    /// Starts the preparation task of queue `run`, when none runs. Returns
    /// `false` when one runs or the queue is not `run`.
    pub fn start_preparing(&mut self, run: u64) -> bool {
        if self.run != run || self.preparing || self.rows.is_empty() {
            return false;
        }
        self.preparing = true;
        true
    }

    /// The next waiting row of queue `run`, which is then preparing, with
    /// the cancellation of the queue. `None` ends the preparation task:
    /// no row waits, or the queue is closed or replaced.
    pub fn next(&mut self, run: u64) -> Option<(usize, String, PlanKind, CancellationToken)> {
        if self.run != run {
            return None;
        }
        let cancel: CancellationToken = self.cancel.clone()?;
        let found = self
            .rows
            .iter_mut()
            .enumerate()
            .find(|(_, row)| matches!(row.state, QueueRowState::Waiting));
        let Some((index, row)) = found else {
            self.preparing = false;
            return None;
        };
        row.state = QueueRowState::Preparing;
        Some((index, row.rule.clone(), row.kind, cancel))
    }

    /// Records the plan of row `index` of queue `run`. A result of a closed
    /// or replaced queue, or of a row that does not prepare, is not kept.
    pub fn finish(
        &mut self,
        run: u64,
        index: usize,
        result: Result<CleanupProposal, ActionState>,
    ) -> bool {
        if self.run != run {
            return false;
        }
        match self.rows.get_mut(index) {
            Some(row) if matches!(row.state, QueueRowState::Preparing) => {
                row.state = match result {
                    Ok(proposal) => QueueRowState::Ready(Arc::new(proposal)),
                    Err(state) => QueueRowState::Failed(state),
                };
                true
            }
            _ => false,
        }
    }

    /// Dismisses row `index` when its plan is ready or failed. The other
    /// rows stay.
    pub fn dismiss(&mut self, index: usize) {
        if let Some(row) = self.rows.get_mut(index)
            && matches!(
                row.state,
                QueueRowState::Ready(_) | QueueRowState::Failed(_)
            )
        {
            row.state = QueueRowState::Dismissed;
        }
    }

    /// Records that row `index` was applied, and gives its plan, when it is
    /// ready and not expired at `now`. An expired plan is refused: it stays
    /// for "Make again".
    pub fn apply(&mut self, index: usize, now: SystemTime) -> Option<Arc<CleanupProposal>> {
        let row: &mut QueueRow = self.rows.get_mut(index)?;
        let QueueRowState::Ready(proposal) = &row.state else {
            return None;
        };
        if proposal.expired(now) || !proposal.has_targets() {
            return None;
        }
        let proposal: Arc<CleanupProposal> = Arc::clone(proposal);
        row.state = QueueRowState::Sent;
        Some(proposal)
    }

    /// Makes the plan of row `index` again when it expired at `now`: the
    /// row waits. Gives the number of the queue, for a new preparation task.
    pub fn renew(&mut self, index: usize, now: SystemTime) -> Option<u64> {
        let row: &mut QueueRow = self.rows.get_mut(index)?;
        if !matches!(&row.state, QueueRowState::Ready(proposal) if proposal.expired(now)) {
            return None;
        }
        row.state = QueueRowState::Waiting;
        Some(self.run)
    }

    /// The rule of row `index`.
    #[must_use]
    pub fn rule(&self, index: usize) -> Option<&str> {
        self.rows.get(index).map(|row| row.rule.as_str())
    }

    /// The number of the queue.
    #[must_use]
    pub const fn run(&self) -> u64 {
        self.run
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn proposal(rule: &str, expires_at: SystemTime) -> CleanupProposal {
        let mut proposal = crate::actions::fixture_cleanup::proposal_for_tests(rule);
        proposal.expires_at = expires_at;
        proposal
    }

    fn opened() -> (CleanupQueue, u64) {
        let mut queue = CleanupQueue::default();
        let run = queue.open(vec![
            ("cargo.registry-cache".to_owned(), PlanKind::Owner),
            ("project.dependency-directory".to_owned(), PlanKind::Evict),
            ("go.build-cache".to_owned(), PlanKind::Owner),
        ]);
        (queue, run)
    }

    #[test]
    fn the_plans_are_made_one_after_the_other_and_the_highest_risk_comes_first() {
        let (mut queue, run) = opened();
        assert!(queue.start_preparing(run));
        assert!(!queue.start_preparing(run), "one task at a time");
        let order: Vec<&str> = queue
            .rows()
            .iter()
            .map(|(_, row)| row.rule.as_str())
            .collect();
        assert_eq!(
            order,
            [
                "project.dependency-directory",
                "cargo.registry-cache",
                "go.build-cache"
            ]
        );
        let later = SystemTime::now() + Duration::from_secs(300);
        let mut prepared: Vec<String> = Vec::new();
        while let Some((index, rule, _, _)) = queue.next(run) {
            // Only one row prepares at a time.
            let preparing = queue
                .rows()
                .iter()
                .filter(|(_, row)| matches!(row.state, QueueRowState::Preparing))
                .count();
            assert_eq!(preparing, 1);
            assert!(queue.finish(run, index, Ok(proposal(&rule, later))));
            prepared.push(rule);
        }
        assert_eq!(prepared.len(), 3);
        assert!(queue.start_preparing(run), "the task ended");
    }

    #[test]
    fn a_dismissal_leaves_the_other_plans_and_each_apply_is_its_own() {
        let (mut queue, run) = opened();
        let later = SystemTime::now() + Duration::from_secs(300);
        while let Some((index, rule, _, _)) = queue.next(run) {
            queue.finish(run, index, Ok(proposal(&rule, later)));
        }
        queue.dismiss(0);
        let ready: usize = queue
            .rows()
            .iter()
            .filter(|(_, row)| matches!(row.state, QueueRowState::Ready(_)))
            .count();
        assert_eq!(ready, 2);
        let now = SystemTime::now();
        assert!(
            queue.apply(0, now).is_none(),
            "a dismissed plan is not applied"
        );
        let applied = queue.apply(1, now).unwrap();
        assert_eq!(applied.rule, "project.dependency-directory");
        assert!(matches!(queue.rows[1].state, QueueRowState::Sent));
        assert!(matches!(queue.rows[2].state, QueueRowState::Ready(_)));
        assert!(queue.apply(1, now).is_none(), "a plan is applied one time");
    }

    #[test]
    fn an_expired_plan_is_refused_and_made_again_on_request() {
        let (mut queue, run) = opened();
        let earlier = SystemTime::now() - Duration::from_secs(1);
        let (index, rule, _, _) = queue.next(run).unwrap();
        queue.finish(run, index, Ok(proposal(&rule, earlier)));
        assert!(queue.apply(index, SystemTime::now()).is_none());
        assert!(matches!(queue.rows[index].state, QueueRowState::Ready(_)));
        assert_eq!(queue.renew(index, SystemTime::now()), Some(run));
        assert!(matches!(queue.rows[index].state, QueueRowState::Waiting));
        // A row that waits, a sent row, and a dismissed row are not made
        // again, and a sent row is not dismissed.
        assert_eq!(queue.renew(index, SystemTime::now()), None);
        let later = SystemTime::now() + Duration::from_secs(300);
        let (next, rule, _, _) = queue.next(run).unwrap();
        queue.finish(run, next, Ok(proposal(&rule, later)));
        assert!(queue.apply(next, SystemTime::now()).is_some());
        queue.dismiss(next);
        assert!(matches!(queue.rows[next].state, QueueRowState::Sent));
        assert_eq!(queue.renew(next, SystemTime::now()), None);
    }

    #[test]
    fn a_close_cancels_the_preparation_and_keeps_no_result() {
        let (mut queue, run) = opened();
        let (index, rule, _, cancel) = queue.next(run).unwrap();
        queue.close();
        assert!(cancel.is_cancelled());
        assert!(!queue.is_open());
        let later = SystemTime::now() + Duration::from_secs(300);
        assert!(!queue.finish(run, index, Ok(proposal(&rule, later))));
        assert!(queue.next(run).is_none());
        // A new queue does not take a result of the earlier one.
        let again = queue.open(vec![("go.build-cache".to_owned(), PlanKind::Owner)]);
        assert_ne!(again, run);
        assert!(!queue.finish(run, 0, Ok(proposal(&rule, later))));
    }

    #[test]
    fn the_selection_toggles() {
        let mut queue = CleanupQueue::default();
        queue.toggle("a");
        queue.toggle("b");
        queue.toggle("a");
        assert_eq!(queue.selection.iter().collect::<Vec<_>>(), ["b"]);
    }
}
