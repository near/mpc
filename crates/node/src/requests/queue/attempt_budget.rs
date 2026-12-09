use super::{
    ComputationProgress, MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER,
    MAX_ATTEMPTS_PER_REQUEST_AS_LEADER, MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE,
};
use crate::indexer::types::ChainRespondArgs;

#[derive(Clone, Copy)]
pub(crate) struct AttemptBudget {
    max_attempts: u64,
}

impl AttemptBudget {
    pub(crate) fn for_leader(rank: usize) -> Self {
        Self {
            max_attempts: if rank == 0 {
                MAX_ATTEMPTS_PER_REQUEST_AS_LEADER
            } else {
                MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER
            },
        }
    }
}

pub(crate) enum ComputationProgressStatus {
    NewAttempt,
    Pending,
    MaxAttemptsExceeded,
}

impl<ChainRespondArgsType: ChainRespondArgs> ComputationProgress<ChainRespondArgsType> {
    /// Returns [`ComputationProgressStatus::MaxAttemptsExceeded`] once [`Self::attempts`] reaches
    /// `budget`, [`ComputationProgressStatus::Pending`] while the last submitted response may still
    /// finalize, and otherwise increments [`Self::attempts`] and returns
    /// [`ComputationProgressStatus::NewAttempt`].
    pub(crate) fn update_computation_progress(
        &mut self,
        now: near_time::Instant,
        budget: AttemptBudget,
    ) -> ComputationProgressStatus {
        if self.attempts >= budget.max_attempts {
            ComputationProgressStatus::MaxAttemptsExceeded
        } else if self
            .last_response_submission
            .is_some_and(|t| now < t + MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE)
        {
            ComputationProgressStatus::Pending
        } else {
            self.attempts += 1;
            ComputationProgressStatus::NewAttempt
        }
    }
}
