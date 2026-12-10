use super::queue::{
    ComputationProgress, EligibleLeadersAndHeights, PendingRequests, QueuedRequest,
    RefineEligibleLeaders,
};
use crate::indexer::types::ChainRespondArgs;
use crate::network::liveness::{ReadAllAliveParticipants, ReadFirstHandIndexerHeights};
use crate::primitives::ParticipantId;
use crate::types::Request;
use near_contract_transport::{BlockCount, BlockHeight};
use std::collections::{BinaryHeap, HashSet};
use std::fmt::Debug;
use std::fmt::Write;
use std::sync::{Arc, Mutex};

const NUM_COMPLETED_REQUESTS_TO_KEEP: usize = 100;

/// A completed request, kept for surfacing on the queue's debug
/// endpoints (`/debug/signatures`, `/debug/ckds`).
pub(super) struct CompletedRequest<RequestType, ChainRespondArgsType> {
    pub request: RequestType,
    pub progress: Arc<Mutex<ComputationProgress<ChainRespondArgsType>>>,
    pub indexed_block_height: BlockHeight,
    /// The block height at which the request was responded to successfully,
    /// as well as the delay in wall time observed from the indexer.
    pub completion_delay: Option<(BlockCount, near_time::Duration)>,
}

/// A buffer of completed requests, surfaced on the queue's debug
/// endpoints (`/debug/signatures`, `/debug/ckds`). Keeps the most
/// recent `NUM_COMPLETED_REQUESTS_TO_KEEP` requests.
pub(super) struct CompletedRequests<RequestType, ChainRespondArgsType> {
    /// Min-heap, so that the oldest requests are at the front to be removed.
    requests: BinaryHeap<CompletedRequest<RequestType, ChainRespondArgsType>>,
}

impl<RequestType: Request, ChainRespondArgsType> Default
    for CompletedRequests<RequestType, ChainRespondArgsType>
{
    fn default() -> Self {
        Self {
            requests: Default::default(),
        }
    }
}

impl<RequestType: Request, ChainRespondArgsType> PartialEq
    for CompletedRequest<RequestType, ChainRespondArgsType>
{
    fn eq(&self, other: &Self) -> bool {
        self.indexed_block_height == other.indexed_block_height
            && self.request.get_id() == other.request.get_id()
    }
}

impl<RequestType: Request, ChainRespondArgsType> Eq
    for CompletedRequest<RequestType, ChainRespondArgsType>
{
}

impl<RequestType: Request, ChainRespondArgsType> PartialOrd
    for CompletedRequest<RequestType, ChainRespondArgsType>
{
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<RequestType: Request, ChainRespondArgsType> Ord
    for CompletedRequest<RequestType, ChainRespondArgsType>
{
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.indexed_block_height, self.request.get_id())
            .cmp(&(other.indexed_block_height, other.request.get_id()))
            // Reverse to invert max heap to min heap.
            .reverse()
    }
}

impl<RequestType: Request, ChainRespondArgsType: ChainRespondArgs>
    CompletedRequests<RequestType, ChainRespondArgsType>
{
    pub fn add_completed_request(
        &mut self,
        request: CompletedRequest<RequestType, ChainRespondArgsType>,
    ) {
        self.requests.push(request);
        if self.requests.len() > NUM_COMPLETED_REQUESTS_TO_KEEP {
            self.requests.pop();
        }
    }
}

impl<RequestType: Request, ChainRespondArgsType> Debug
    for CompletedRequest<RequestType, ChainRespondArgsType>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (leader, attempts) = {
            let progress = self.progress.lock().unwrap();
            (progress.presumed_leader, progress.attempts)
        };
        write!(
            f,
            "  [completed] blk {:>10} -> {:<24} id: {} rx: {:<44} tries: {:<2} leader: {:<2}",
            self.indexed_block_height,
            self.completion_delay
                .map(|(delay_blocks, delay_time)| {
                    let duration_rounded_to_ms =
                        near_time::Duration::milliseconds(delay_time.whole_milliseconds() as i64);
                    format!(
                        "{:>10} (+{}, {})",
                        self.indexed_block_height + delay_blocks,
                        delay_blocks,
                        duration_rounded_to_ms,
                    )
                })
                .unwrap_or("?".to_string()),
            &self.request.get_id().to_string()[0..6],
            format!("{:?}", self.request.get_receipt_id()),
            attempts,
            leader.map(|x| x.to_string()).unwrap_or("?".to_string()),
        )
    }
}

impl<RequestType: Request, ChainRespondArgsType: ChainRespondArgs>
    QueuedRequest<RequestType, ChainRespondArgsType>
{
    fn debug_print(
        &self,
        clock: &near_time::Clock,
        me: ParticipantId,
        eligible_leaders: &HashSet<ParticipantId>,
    ) -> String {
        let mut output = String::new();
        let current_leader = self.current_leader(eligible_leaders);
        let presumed_leader = self.computation_progress.lock().unwrap().presumed_leader;
        write!(
            &mut output,
            "  {:>11} blk {:>10} -> {:<24} id: {} rx: {:<44} tries: {:<2}",
            if current_leader == Some(me) || presumed_leader == Some(me) {
                "[leader]"
            } else {
                ""
            },
            self.block_height,
            "?",
            &self.request.get_id().to_string()[0..6],
            format!("{:?}", self.request.get_receipt_id()),
            self.computation_progress.lock().unwrap().attempts,
        )
        .unwrap();
        if self.active_attempt.strong_count() > 0 {
            write!(&mut output, " computing").unwrap();
        } else {
            let last_response_submission = self
                .computation_progress
                .lock()
                .unwrap()
                .last_response_submission;
            if let Some(time) = last_response_submission {
                write!(
                    &mut output,
                    " responded: {}s",
                    clock.now().duration_since(time).as_secs()
                )
                .unwrap();
            }
        }
        write!(&mut output, " elect:").unwrap();
        for participant in self.leader_selection_order.iter() {
            if Some(*participant) == current_leader {
                write!(&mut output, " 🗸{}", participant).unwrap();
            } else {
                write!(&mut output, " ✗{}", participant).unwrap();
            }
        }
        output
    }
}

impl<RequestType, ChainRespondArgsType, AliveParticipantReader, Refiner> Debug
    for PendingRequests<RequestType, ChainRespondArgsType, AliveParticipantReader, Refiner>
where
    RequestType: Request + Clone,
    ChainRespondArgsType: ChainRespondArgs,
    AliveParticipantReader: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
    Refiner: RefineEligibleLeaders<RequestType>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut request_lines = Vec::new();
        let EligibleLeadersAndHeights {
            eligible_leaders,
            reference_height,
            ..
        } = self.eligible_leaders_and_heights();
        let online_participants = self.network_api.read_alive_participants();
        let indexer_heights = self.network_api.read_first_hand_indexer_heights();

        for request in self.requests.values() {
            let request_eligible_leaders = self
                .refine_eligible_leaders
                .refine(&request.request, &eligible_leaders);
            let debug_line = request.debug_print(
                &self.clock,
                self.my_participant_id,
                &request_eligible_leaders,
            );
            request_lines.push((request.block_height, request.request.get_id(), debug_line));
        }

        for completed in &self.recently_completed_requests.requests {
            let debug_line = format!("{:?}", completed);
            request_lines.push((
                completed.indexed_block_height,
                completed.request.get_id(),
                debug_line,
            ));
        }

        request_lines.sort_unstable_by_key(|(block_height, id, _)| (*block_height, *id));
        request_lines.reverse();

        writeln!(f, "Participants:")?;
        for participant in &self.all_participants {
            writeln!(
                f,
                "  {:>11}: [{}] eligible leader  [{}] online   index height: {:>10}",
                format!("{}", participant),
                if eligible_leaders.contains(participant) {
                    "🗸"
                } else {
                    " "
                },
                if online_participants.contains(participant) {
                    "🗸"
                } else {
                    " "
                },
                indexer_heights
                    .get(participant)
                    .copied()
                    .unwrap_or(BlockHeight::new(0)),
            )?;
        }

        writeln!(f, "Reference block height: {}", reference_height)?;

        writeln!(f, "Recent {}s:", RequestType::get_type())?;
        for (_, _, debug_line) in request_lines {
            writeln!(f, "{}", debug_line)?;
        }

        Ok(())
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{BlockCount, BlockHeight, CompletedRequest, CompletedRequests};
    use crate::types::{CKDRequest, SignatureRequest};
    use mpc_primitives::domain::DomainId;
    use near_indexer_primitives::CryptoHash;
    use near_mpc_contract_interface::call_args as contract_args;
    use near_mpc_contract_interface::types::{Payload, Tweak};
    use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};

    #[test]
    fn completed_requests__should_keep_the_latest_ckd_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut completed =
            CompletedRequests::<CKDRequest, contract_args::CKDRespondArgs>::default();
        let mut indices = (0..200).collect::<Vec<_>>();
        indices.shuffle(&mut rng);

        // When
        for i in indices {
            completed.add_completed_request(CompletedRequest {
                request: CKDRequest {
                    id: CryptoHash(rng.random()).into(),
                    receipt_id: CryptoHash(rng.random()),
                    app_public_key: near_mpc_contract_interface::types::CKDAppPublicKey::AppPublicKey("bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6".parse().unwrap()),
                    app_id: [1u8; 32].into(),
                    timestamp_nanosec: 0,
                    domain_id: DomainId::legacy_ecdsa_id(),
                },
                progress: Default::default(),
                indexed_block_height: BlockHeight::new(i),
                completion_delay: if rng.random::<bool>() {
                    None
                } else {
                    Some((
                        BlockCount::new(rng.random::<u64>() % 100),
                        near_time::Duration::milliseconds(100),
                    ))
                },
            });
        }

        // Then
        let mut kept_indices = completed
            .requests
            .iter()
            .map(|r| r.indexed_block_height)
            .collect::<Vec<_>>();
        kept_indices.sort_unstable();
        assert_eq!(
            kept_indices,
            (100..200).map(BlockHeight::new).collect::<Vec<_>>()
        );
    }

    #[test]
    fn completed_requests__should_keep_the_latest_signature_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut completed =
            CompletedRequests::<SignatureRequest, contract_args::SignatureRespondArgs>::default();
        let mut indices = (0..200).collect::<Vec<_>>();
        indices.shuffle(&mut rng);

        // When
        for i in indices {
            completed.add_completed_request(CompletedRequest {
                request: SignatureRequest {
                    id: CryptoHash(rng.random()).into(),
                    receipt_id: CryptoHash(rng.random()),
                    payload: Payload::from_legacy_ecdsa([0; 32]),
                    tweak: Tweak::new([0; 32]),
                    timestamp_nanosec: Default::default(),
                    domain: DomainId::legacy_ecdsa_id(),
                },
                progress: Default::default(),
                indexed_block_height: BlockHeight::new(i),
                completion_delay: if rng.random::<bool>() {
                    None
                } else {
                    Some((
                        BlockCount::new(rng.random::<u64>() % 100),
                        near_time::Duration::milliseconds(100),
                    ))
                },
            });
        }

        // Then
        let mut kept_indices = completed
            .requests
            .iter()
            .map(|r| r.indexed_block_height)
            .collect::<Vec<_>>();
        kept_indices.sort_unstable();
        assert_eq!(
            kept_indices,
            (100..200).map(BlockHeight::new).collect::<Vec<_>>()
        );
    }
}
