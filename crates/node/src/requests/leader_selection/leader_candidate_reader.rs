use super::leader_candidates::LeaderCandidates;
use super::reference_height;
use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::network::liveness::{ReadAllAliveParticipants, ReadFirstHandIndexerHeights};
use crate::primitives::ParticipantId;
use crate::requests::queue::ReadLeaderCandidates;
use near_contract_transport::{BlockCount, BlockHeight};
use near_mpc_contract_interface::types as dtos;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use tokio::sync::watch;

/// A participant is considered stale if its indexer's highest height is more than this many
/// blocks behind the [reference height](reference_height::reference_height).
const STALE_PARTICIPANT_THRESHOLD: BlockCount = BlockCount::new(10);

#[derive(Clone)]
pub(crate) struct LeaderCandidateReader<T> {
    pub(super) all_participants: Vec<ParticipantId>,
    pub(super) network_connectivity: T,
    pub(super) supporters_by_foreign_chain: watch::Receiver<SupportersByForeignChain>,
    pub(super) signing_thresholds: BTreeMap<dtos::DomainId, dtos::SigningThreshold>,
}

impl<T> ReadLeaderCandidates for LeaderCandidateReader<T>
where
    T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
{
    type LeaderCandidates = LeaderCandidates;

    fn read_leader_candidates(&self) -> LeaderCandidates {
        LeaderCandidates {
            leader_candidates: self.leader_candidates(),
            supporters_by_foreign_chain: self.supporters_by_foreign_chain.borrow().clone(),
            signing_thresholds: self.signing_thresholds.clone(),
        }
    }
}

impl<T> LeaderCandidateReader<T> {
    pub(crate) fn new(
        all_participants: Vec<ParticipantId>,
        network_connectivity: T,
        supporters_by_foreign_chain: watch::Receiver<SupportersByForeignChain>,
        signing_thresholds: BTreeMap<dtos::DomainId, dtos::SigningThreshold>,
    ) -> Self {
        Self {
            all_participants,
            network_connectivity,
            supporters_by_foreign_chain,
            signing_thresholds,
        }
    }
}

impl<T> LeaderCandidateReader<T>
where
    T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
{
    fn leader_candidates(&self) -> HashSet<ParticipantId> {
        let alive_participants = self.network_connectivity.read_alive_participants();
        let indexer_heights = self.network_connectivity.read_first_hand_indexer_heights();
        leader_candidates(
            &self.all_participants,
            &alive_participants,
            &indexer_heights,
        )
    }
}

pub(super) fn leader_candidates(
    all_participants: &[ParticipantId],
    alive_participants: &BTreeSet<ParticipantId>,
    indexer_heights: &BTreeMap<ParticipantId, BlockHeight>,
) -> HashSet<ParticipantId> {
    let reference_height = reference_height::reference_height(alive_participants, indexer_heights);
    all_participants
        .iter()
        .filter(|p| {
            alive_participants.contains(p)
                && reference_height::height_of(indexer_heights, p)
                    .saturating_add(STALE_PARTICIPANT_THRESHOLD)
                    >= reference_height
        })
        .copied()
        .collect()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::LeaderCandidateReader;
    use crate::foreign_chain_policy::SupportersByForeignChain;
    use crate::network::liveness::testing::MockLivenessReader;
    use crate::requests::leader_selection::test_utils::{ALL_PARTICIPANTS, ME, PEER, PEERS};
    use near_contract_transport::BlockHeight;
    use rstest::rstest;
    use std::collections::{BTreeMap, HashSet};
    use tokio::sync::watch;

    #[rstest]
    #[case::slightly_ahead(BlockHeight::from(120))]
    #[case::at_maximum_height(BlockHeight::from(u64::MAX))]
    fn leader_candidates__should_ignore_a_single_peer_far_ahead(#[case] peer_height: BlockHeight) {
        // Given
        let network = MockLivenessReader::new(ME, &PEERS);
        for participant in ALL_PARTICIPANTS {
            network.set_height(participant, BlockHeight::from(100));
        }
        network.set_height(PEER, peer_height);
        let (_supporters_sender, supporters) = watch::channel(SupportersByForeignChain::new());
        let reader = LeaderCandidateReader::new(
            ALL_PARTICIPANTS.to_vec(),
            network,
            supporters,
            BTreeMap::new(),
        );

        // When
        let leader_candidates = reader.leader_candidates();

        // Then
        assert_eq!(leader_candidates, HashSet::from(ALL_PARTICIPANTS));
    }
}
