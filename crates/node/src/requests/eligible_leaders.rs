use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::network::liveness::{ReadAllAliveParticipants, ReadFirstHandIndexerHeights};
use crate::primitives::ParticipantId;
use crate::requests::queue::ReadEligibleLeaders;
use crate::types::Request;
use near_contract_transport::{BlockCount, BlockHeight};
use near_mpc_contract_interface::types as dtos;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use tokio::sync::watch;

const STALE_PARTICIPANT_THRESHOLD: BlockCount = BlockCount::new(10);

#[derive(Clone)]
pub(crate) struct EligibleLeaderReader<T> {
    all_participants: Vec<ParticipantId>,
    network_connectivity: T,
    supporters_by_foreign_chain: watch::Receiver<SupportersByForeignChain>,
    signing_thresholds: BTreeMap<dtos::DomainId, u64>,
}

impl<T> ReadEligibleLeaders for EligibleLeaderReader<T>
where
    T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
{
    fn read_eligible_leaders<R: Request>(&self, request: &R) -> HashSet<ParticipantId> {
        let eligible_leaders = self.eligible_leaders();
        match request.get_foreign_chain() {
            Some(chain) => {
                self.eligible_supporters_of(chain, request.get_domain_id(), &eligible_leaders)
            }
            None => eligible_leaders,
        }
    }
}

impl<T> EligibleLeaderReader<T> {
    pub(crate) fn new(
        all_participants: Vec<ParticipantId>,
        network_connectivity: T,
        supporters_by_foreign_chain: watch::Receiver<SupportersByForeignChain>,
        signing_thresholds: BTreeMap<dtos::DomainId, u64>,
    ) -> Self {
        Self {
            all_participants,
            network_connectivity,
            supporters_by_foreign_chain,
            signing_thresholds,
        }
    }

    /// Returns an empty set if fewer of the `eligible_leaders` support `chain` than the signing
    /// threshold of `domain_id`: an attempt would find no chain-compatible triple pair.
    fn eligible_supporters_of(
        &self,
        chain: dtos::ForeignChain,
        domain_id: dtos::DomainId,
        eligible_leaders: &HashSet<ParticipantId>,
    ) -> HashSet<ParticipantId> {
        let eligible_supporters = match self.supporters_by_foreign_chain.borrow().get(&chain) {
            Some(supporters) => supporters & eligible_leaders,
            None => return HashSet::new(),
        };
        match self.signing_thresholds.get(&domain_id) {
            None => {
                tracing::error!(
                    ?chain,
                    ?domain_id,
                    "request for a domain that is not in the running state, this should never happen"
                );
                eligible_supporters
            }
            Some(signing_threshold) => {
                if u64::try_from(eligible_supporters.len())
                    .is_ok_and(|count| count >= *signing_threshold)
                {
                    eligible_supporters
                } else {
                    HashSet::new()
                }
            }
        }
    }
}

impl<T> EligibleLeaderReader<T>
where
    T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
{
    fn eligible_leaders(&self) -> HashSet<ParticipantId> {
        let alive_participants = self.network_connectivity.read_alive_participants();
        let indexer_heights = self.network_connectivity.read_first_hand_indexer_heights();
        eligible_leaders(
            &self.all_participants,
            &alive_participants,
            &indexer_heights,
        )
    }
}

fn eligible_leaders(
    all_participants: &[ParticipantId],
    alive_participants: &BTreeSet<ParticipantId>,
    indexer_heights: &BTreeMap<ParticipantId, BlockHeight>,
) -> HashSet<ParticipantId> {
    let reference_height = reference_height(alive_participants, indexer_heights);
    all_participants
        .iter()
        .filter(|p| {
            alive_participants.contains(p)
                && height_of(indexer_heights, p).saturating_add(STALE_PARTICIPANT_THRESHOLD)
                    >= reference_height
        })
        .copied()
        .collect()
}

/// The reference height is the height that a majority of alive participants has reached. Peers
/// self-report their heights, and the majority keeps a minority of them from raising the
/// reference height so far that every honest participant looks stale. Our own height is only
/// one of the inputs, not a floor, so that nodes with the same view of the heights agree on the
/// eligible leaders.
fn reference_height(
    alive_participants: &BTreeSet<ParticipantId>,
    indexer_heights: &BTreeMap<ParticipantId, BlockHeight>,
) -> BlockHeight {
    let alive_heights = alive_participants
        .iter()
        .map(|participant| height_of(indexer_heights, participant));
    majority_height(alive_heights).unwrap_or(BlockHeight::new(0))
}

fn height_of(
    indexer_heights: &BTreeMap<ParticipantId, BlockHeight>,
    participant: &ParticipantId,
) -> BlockHeight {
    indexer_heights
        .get(participant)
        .copied()
        .unwrap_or(BlockHeight::new(0))
}

/// Returns the highest height reached by more than half of `heights` (their lower median), or
/// `None` if `heights` is empty.
fn majority_height(heights: impl IntoIterator<Item = BlockHeight>) -> Option<BlockHeight> {
    let mut heights: Vec<BlockHeight> = heights.into_iter().collect();
    heights.sort_unstable_by_key(|height| Reverse(*height));
    heights.get(heights.len() / 2).copied()
}

mod debug {
    use super::EligibleLeaderReader;
    use crate::network::liveness::{ReadAllAliveParticipants, ReadFirstHandIndexerHeights};
    use crate::primitives::ParticipantId;
    use near_contract_transport::BlockHeight;
    use std::collections::HashSet;
    use std::fmt::{self, Debug, Write as _};

    const GOOD: &str = "🗸";
    const DEAD: &str = "dead";
    const STALE: &str = "stale";
    const NOT_REGISTERED: &str = "n/a";
    const STATUS_COLUMN_MIN_WIDTH: usize = 5;

    impl<T> Debug for EligibleLeaderReader<T>
    where
        T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
    {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let alive_participants = self.network_connectivity.read_alive_participants();
            let indexer_heights = self.network_connectivity.read_first_hand_indexer_heights();
            let supporters_by_foreign_chain = self.supporters_by_foreign_chain.borrow().clone();
            let reference_height = super::reference_height(&alive_participants, &indexer_heights);
            let eligible_leaders = super::eligible_leaders(
                &self.all_participants,
                &alive_participants,
                &indexer_heights,
            );
            let foreign_chain_columns: Vec<ForeignChainColumn> = supporters_by_foreign_chain
                .iter()
                .map(|(chain, supporters)| ForeignChainColumn {
                    chain_name: format!("{chain:?}"),
                    supporters,
                })
                .collect();

            let mut header = format!(
                "participant  indexer height  {:>STATUS_COLUMN_MIN_WIDTH$}",
                "Near"
            );
            for foreign_chain_column in &foreign_chain_columns {
                write!(
                    header,
                    "  {:>width$}",
                    foreign_chain_column.chain_name,
                    width = foreign_chain_column.width(),
                )?;
            }

            writeln!(f, "Participants:")?;
            writeln!(f, "{header}")?;
            for participant in &self.all_participants {
                let indexer_height = indexer_heights
                    .get(participant)
                    .map_or_else(|| "none".to_string(), BlockHeight::to_string);
                let near_status = if !alive_participants.contains(participant) {
                    DEAD
                } else if eligible_leaders.contains(participant) {
                    GOOD
                } else {
                    STALE
                };
                write!(
                    f,
                    "{:>11}  {:>14}  {:>STATUS_COLUMN_MIN_WIDTH$}",
                    participant.to_string(),
                    indexer_height,
                    near_status,
                )?;
                for foreign_chain_column in &foreign_chain_columns {
                    write!(
                        f,
                        "  {:>width$}",
                        foreign_chain_column.status_of(participant, near_status),
                        width = foreign_chain_column.width(),
                    )?;
                }
                writeln!(f)?;
            }
            writeln!(f, "{}", "-".repeat(header.chars().count()))?;
            write!(
                f,
                "{:>11}  {:>14}  {:>STATUS_COLUMN_MIN_WIDTH$}",
                "total",
                "",
                eligible_leaders.len(),
            )?;
            for foreign_chain_column in &foreign_chain_columns {
                write!(
                    f,
                    "  {:>width$}",
                    foreign_chain_column
                        .supporters
                        .intersection(&eligible_leaders)
                        .count(),
                    width = foreign_chain_column.width(),
                )?;
            }
            writeln!(f)?;
            writeln!(f, "Reference height: {reference_height}")
        }
    }

    struct ForeignChainColumn<'a> {
        chain_name: String,
        supporters: &'a HashSet<ParticipantId>,
    }

    impl ForeignChainColumn<'_> {
        fn width(&self) -> usize {
            self.chain_name.len().max(STATUS_COLUMN_MIN_WIDTH)
        }

        fn status_of(
            &self,
            participant: &ParticipantId,
            near_status: &'static str,
        ) -> &'static str {
            if self.supporters.contains(participant) {
                near_status
            } else {
                NOT_REGISTERED
            }
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::EligibleLeaderReader;
    use crate::foreign_chain_policy::SupportersByForeignChain;
    use crate::network::liveness::testing::MockLivenessReader;
    use crate::primitives::ParticipantId;
    use crate::requests::queue::ReadEligibleLeaders;
    use crate::types::VerifyForeignTxRequest;
    use near_contract_transport::BlockHeight;
    use near_mpc_contract_interface::types as dtos;
    use rstest::rstest;
    use std::collections::{BTreeMap, HashSet};
    use tokio::sync::watch;

    const DOMAIN_ID: dtos::DomainId = dtos::DomainId(0);
    const ME: ParticipantId = ParticipantId::from_raw(0);
    const PEER: ParticipantId = ParticipantId::from_raw(1);
    const PEERS: [ParticipantId; 3] =
        [PEER, ParticipantId::from_raw(2), ParticipantId::from_raw(3)];
    const ALL_PARTICIPANTS: [ParticipantId; 4] = [ME, PEERS[0], PEERS[1], PEERS[2]];

    #[rstest]
    #[case::slightly_ahead(BlockHeight::from(120))]
    #[case::at_maximum_height(BlockHeight::from(u64::MAX))]
    fn eligible_leaders__should_ignore_a_single_peer_far_ahead(#[case] peer_height: BlockHeight) {
        // Given
        let network = MockLivenessReader::new(ME, &PEERS);
        for participant in ALL_PARTICIPANTS {
            network.set_height(participant, BlockHeight::from(100));
        }
        network.set_height(PEER, peer_height);
        let (_supporters_sender, supporters) = watch::channel(SupportersByForeignChain::new());
        let reader = EligibleLeaderReader::new(
            ALL_PARTICIPANTS.to_vec(),
            network,
            supporters,
            BTreeMap::new(),
        );

        // When
        let eligible_leaders = reader.eligible_leaders();

        // Then
        assert_eq!(eligible_leaders, HashSet::from(ALL_PARTICIPANTS));
    }

    #[rstest]
    #[case::chain_without_supporters(SupportersByForeignChain::new(), 1, &[1], &[])]
    #[case::supporters_partly_eligible(bitcoin_supporters(&[1, 2]), 1, &[1], &[1])]
    #[case::eligible_supporters_below_quorum(bitcoin_supporters(&[1, 2, 3]), 2, &[1], &[])]
    #[case::eligible_supporters_reach_quorum(bitcoin_supporters(&[1, 2, 3]), 2, &[1, 2], &[1, 2])]
    fn read_eligible_leaders__should_return_eligible_supporters_only_if_they_reach_quorum(
        #[case] supporters: SupportersByForeignChain,
        #[case] quorum: u64,
        #[case] connected_peers: &[u32],
        #[case] expected: &[u32],
    ) {
        // Given
        let (_supporters_sender, supporters) = watch::channel(supporters);
        let reader = reader_connected_to(connected_peers, supporters, quorum);

        // When
        let eligible_leaders = reader.read_eligible_leaders(&bitcoin_verify_foreign_tx_request());

        // Then
        assert_eq!(eligible_leaders, participant_set(expected));
    }

    #[rstest]
    #[case::domain_requiring_two_signers(DOMAIN_ID, &[1, 2])]
    #[case::domain_requiring_three_signers(dtos::DomainId(1), &[])]
    fn read_eligible_leaders__should_apply_the_required_active_signers_of_the_request_domain(
        #[case] domain_id: dtos::DomainId,
        #[case] expected: &[u32],
    ) {
        // Given
        let (_supporters_sender, supporters) = watch::channel(bitcoin_supporters(&[1, 2, 3]));
        let reader = EligibleLeaderReader::new(
            ALL_PARTICIPANTS.to_vec(),
            MockLivenessReader::new(ME, &[PEERS[0], PEERS[1]]),
            supporters,
            BTreeMap::from([(DOMAIN_ID, 2), (dtos::DomainId(1), 3)]),
        );
        let request = VerifyForeignTxRequest {
            domain_id,
            ..bitcoin_verify_foreign_tx_request()
        };

        // When
        let eligible_leaders = reader.read_eligible_leaders(&request);

        // Then
        assert_eq!(eligible_leaders, participant_set(expected));
    }

    #[test]
    fn read_eligible_leaders__should_pick_up_republished_supporters() {
        // Given
        let (supporters_sender, supporters) = watch::channel(SupportersByForeignChain::new());
        let reader = reader_connected_to(&[1], supporters, 1);
        assert!(
            reader
                .read_eligible_leaders(&bitcoin_verify_foreign_tx_request())
                .is_empty()
        );

        // When
        supporters_sender.send(bitcoin_supporters(&[0])).unwrap();
        let eligible_leaders = reader.read_eligible_leaders(&bitcoin_verify_foreign_tx_request());

        // Then
        assert_eq!(eligible_leaders, participant_set(&[0]));
    }

    #[test]
    fn debug_fmt__should_print_a_row_per_participant_and_a_column_per_foreign_chain() {
        // Given
        let supporters = SupportersByForeignChain::from([
            (dtos::ForeignChain::Bitcoin, participant_set(&[0, 1, 2])),
            (dtos::ForeignChain::Ethereum, participant_set(&[1, 2, 3])),
        ]);
        let (_supporters_sender, supporters) = watch::channel(supporters);
        let reader = reader_connected_to(&[1, 2], supporters, 2);
        let network_connectivity = &reader.network_connectivity;
        network_connectivity.set_height(ME, BlockHeight::new(120));
        network_connectivity.set_height(PEERS[0], BlockHeight::new(120));
        network_connectivity.set_height(PEERS[1], BlockHeight::new(100));

        // When
        let debug_output = format!("{reader:?}");

        // Then
        let expected = concat!(
            "Participants:\n",
            "participant  indexer height   Near  Bitcoin  Ethereum\n",
            "          0             120      🗸        🗸       n/a\n",
            "          1             120      🗸        🗸         🗸\n",
            "          2             100  stale    stale     stale\n",
            "          3            none   dead      n/a      dead\n",
            "-----------------------------------------------------\n",
            "      total                      2        2         1\n",
            "Reference height: 120\n",
        );
        assert_eq!(debug_output, expected);
    }

    #[rstest]
    #[case::no_heights(vec![], None)]
    #[case::single_height(vec![100], Some(100))]
    #[case::one_of_two_ahead(vec![100, 120], Some(100))]
    #[case::one_of_three_ahead(vec![100, 120, 100], Some(100))]
    #[case::two_of_three_ahead(vec![120, 100, 130], Some(120))]
    #[case::half_ahead(vec![120, 100, 120, 100], Some(100))]
    #[case::three_of_four_ahead(vec![120, 100, 130, 120], Some(120))]
    fn majority_height__should_return_highest_height_reached_by_more_than_half(
        #[case] heights: Vec<u64>,
        #[case] expected: Option<u64>,
    ) {
        // When
        let majority = super::majority_height(heights.into_iter().map(BlockHeight::new));

        // Then
        assert_eq!(majority, expected.map(BlockHeight::new));
    }

    fn reader_connected_to(
        connected_peers: &[u32],
        supporters: watch::Receiver<SupportersByForeignChain>,
        quorum: u64,
    ) -> EligibleLeaderReader<MockLivenessReader> {
        let connected_peers: Vec<ParticipantId> = connected_peers
            .iter()
            .copied()
            .map(ParticipantId::from_raw)
            .collect();
        EligibleLeaderReader::new(
            ALL_PARTICIPANTS.to_vec(),
            MockLivenessReader::new(ME, &connected_peers),
            supporters,
            BTreeMap::from([(DOMAIN_ID, quorum)]),
        )
    }

    fn bitcoin_supporters(ids: &[u32]) -> SupportersByForeignChain {
        SupportersByForeignChain::from([(dtos::ForeignChain::Bitcoin, participant_set(ids))])
    }

    fn participant_set(ids: &[u32]) -> HashSet<ParticipantId> {
        ids.iter().copied().map(ParticipantId::from_raw).collect()
    }

    fn bitcoin_verify_foreign_tx_request() -> VerifyForeignTxRequest {
        VerifyForeignTxRequest {
            id: near_indexer_primitives::CryptoHash([1; 32]).into(),
            receipt_id: near_indexer_primitives::CryptoHash([2; 32]),
            request: dtos::ForeignChainRpcRequest::Bitcoin(dtos::BitcoinRpcRequest {
                tx_id: dtos::BitcoinTxId([3; 32]),
                confirmations: 2.into(),
                extractors: [dtos::BitcoinExtractor::BlockHash].into(),
            }),
            payload_version: dtos::ForeignTxPayloadVersion::V1,
            expected_payload_hash: None,
            timestamp_nanosec: 0,
            domain_id: DOMAIN_ID,
        }
    }
}
