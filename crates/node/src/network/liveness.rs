use crate::primitives::ParticipantId;
use near_contract_transport::{BlockCount, BlockHeight};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

pub trait ReadAllAliveParticipants {
    fn read_alive_participants(&self) -> BTreeSet<ParticipantId>;
}

/// A participant is alive if it is ourselves, or if it is bidirectionally connected and its
/// indexer is at most [`mpc_node_config::MAX_INDEXER_HEIGHT_DIFF`] blocks behind ours.
impl<T> ReadAllAliveParticipants for T
where
    T: ReadBidirectionallyConnectedParticipants + ReadFirstHandIndexerHeights,
{
    fn read_alive_participants(&self) -> BTreeSet<ParticipantId> {
        let my_participant_id = self.my_participant_id();
        let connected_participants = self.bidirectionally_connected_participants();
        let indexer_heights = self.first_hand_indexer_heights_of(
            connected_participants
                .iter()
                .copied()
                .chain([my_participant_id]),
        );
        let height_of = |participant: &ParticipantId| {
            indexer_heights
                .get(participant)
                .copied()
                .unwrap_or(BlockHeight::new(0))
        };
        let my_height = height_of(&my_participant_id);
        connected_participants
            .into_iter()
            .filter(|participant| {
                my_height
                    <= height_of(participant)
                        .saturating_add(BlockCount::new(mpc_node_config::MAX_INDEXER_HEIGHT_DIFF))
            })
            .chain([my_participant_id])
            .collect()
    }
}

pub trait ReadBidirectionallyConnectedParticipants {
    fn my_participant_id(&self) -> ParticipantId;

    fn bidirectionally_connected_participants(&self) -> HashSet<ParticipantId>;
}

pub trait ReadFirstHandIndexerHeights {
    fn first_hand_indexer_heights_of(
        &self,
        participants: impl IntoIterator<Item = ParticipantId>,
    ) -> BTreeMap<ParticipantId, BlockHeight>;
}

impl<T: ReadBidirectionallyConnectedParticipants> ReadBidirectionallyConnectedParticipants
    for Arc<T>
{
    fn my_participant_id(&self) -> ParticipantId {
        T::my_participant_id(self)
    }

    fn bidirectionally_connected_participants(&self) -> HashSet<ParticipantId> {
        T::bidirectionally_connected_participants(self)
    }
}

impl<T: ReadFirstHandIndexerHeights> ReadFirstHandIndexerHeights for Arc<T> {
    fn first_hand_indexer_heights_of(
        &self,
        participants: impl IntoIterator<Item = ParticipantId>,
    ) -> BTreeMap<ParticipantId, BlockHeight> {
        T::first_hand_indexer_heights_of(self, participants)
    }
}

#[cfg(test)]
pub mod testing {
    use super::{ReadBidirectionallyConnectedParticipants, ReadFirstHandIndexerHeights};
    use crate::primitives::ParticipantId;
    use near_contract_transport::BlockHeight;
    use std::collections::{BTreeMap, HashSet};
    use std::sync::Mutex;

    pub struct TestNetworkAPI {
        my_participant_id: ParticipantId,
        connected: Mutex<HashSet<ParticipantId>>,
        heights: Mutex<BTreeMap<ParticipantId, BlockHeight>>,
    }

    impl ReadBidirectionallyConnectedParticipants for TestNetworkAPI {
        fn my_participant_id(&self) -> ParticipantId {
            self.my_participant_id
        }

        fn bidirectionally_connected_participants(&self) -> HashSet<ParticipantId> {
            self.connected.lock().unwrap().clone()
        }
    }

    impl ReadFirstHandIndexerHeights for TestNetworkAPI {
        fn first_hand_indexer_heights_of(
            &self,
            participants: impl IntoIterator<Item = ParticipantId>,
        ) -> BTreeMap<ParticipantId, BlockHeight> {
            let heights = self.heights.lock().unwrap();
            participants
                .into_iter()
                .filter_map(|participant| Some((participant, *heights.get(&participant)?)))
                .collect()
        }
    }

    impl TestNetworkAPI {
        /// All of `connected_participants` are connected, and none has reported a height.
        pub fn new(
            my_participant_id: ParticipantId,
            connected_participants: &[ParticipantId],
        ) -> Self {
            Self {
                my_participant_id,
                connected: Mutex::new(connected_participants.iter().copied().collect()),
                heights: Mutex::new(BTreeMap::new()),
            }
        }

        pub fn bring_down(&self, participant: ParticipantId) {
            self.connected.lock().unwrap().remove(&participant);
        }

        pub fn bring_up(&self, participant: ParticipantId) {
            self.connected.lock().unwrap().insert(participant);
        }

        pub fn set_height(&self, participant: ParticipantId, height: BlockHeight) {
            self.heights.lock().unwrap().insert(participant, height);
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::ReadAllAliveParticipants;
    use super::testing::TestNetworkAPI;
    use crate::primitives::ParticipantId;
    use mpc_node_config::MAX_INDEXER_HEIGHT_DIFF;
    use near_contract_transport::BlockHeight;
    use rstest::rstest;
    use std::collections::BTreeSet;

    const ME: ParticipantId = ParticipantId::from_raw(0);
    const PEER: ParticipantId = ParticipantId::from_raw(1);

    #[rstest]
    #[case::peer_at_our_height(&[(ME, 1000), (PEER, 1000)], &[ME, PEER])]
    #[case::peer_ahead_of_us(&[(ME, 1000), (PEER, u64::MAX)], &[ME, PEER])]
    #[case::peer_behind_by_max_indexer_height_diff(
        &[(ME, 1000 + MAX_INDEXER_HEIGHT_DIFF), (PEER, 1000)],
        &[ME, PEER]
    )]
    #[case::peer_behind_by_more_than_max_indexer_height_diff(
        &[(ME, 1001 + MAX_INDEXER_HEIGHT_DIFF), (PEER, 1000)],
        &[ME]
    )]
    #[case::peer_without_height(&[(ME, 1 + MAX_INDEXER_HEIGHT_DIFF)], &[ME])]
    #[case::we_without_height(&[(PEER, 1000)], &[ME, PEER])]
    fn read_alive_participants__should_include_connected_peer_within_max_indexer_height_diff(
        #[case] heights: &[(ParticipantId, u64)],
        #[case] expected: &[ParticipantId],
    ) {
        // Given
        let network = TestNetworkAPI::new(ME, &[PEER]);
        for (participant, height) in heights {
            network.set_height(*participant, BlockHeight::new(*height));
        }

        // When
        let alive = network.read_alive_participants();

        // Then
        assert_eq!(alive, expected.iter().copied().collect());
    }

    #[test]
    fn read_alive_participants__should_exclude_disconnected_peer() {
        // Given
        let network = TestNetworkAPI::new(ME, &[PEER]);
        network.bring_down(PEER);

        // When
        let alive = network.read_alive_participants();

        // Then
        assert_eq!(alive, BTreeSet::from([ME]));
    }
}
