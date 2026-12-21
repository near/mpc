use super::leader_candidate_reader::{self, LeaderCandidateReader};
use super::reference_height;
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

impl<T> Debug for LeaderCandidateReader<T>
where
    T: ReadAllAliveParticipants + ReadFirstHandIndexerHeights,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alive_participants = self.network_connectivity.read_alive_participants();
        let indexer_heights = self.network_connectivity.read_first_hand_indexer_heights();
        let supporters_by_foreign_chain = self.supporters_by_foreign_chain.borrow().clone();
        let reference_height =
            reference_height::reference_height(&alive_participants, &indexer_heights);
        let leader_candidates = leader_candidate_reader::leader_candidates(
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
            } else if leader_candidates.contains(participant) {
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
            leader_candidates.len(),
        )?;
        for foreign_chain_column in &foreign_chain_columns {
            write!(
                f,
                "  {:>width$}",
                foreign_chain_column
                    .supporters
                    .intersection(&leader_candidates)
                    .count(),
                width = foreign_chain_column.width(),
            )?;
        }
        writeln!(f)?;
        writeln!(f, "Reference height: {reference_height}")?;
        writeln!(f, "Signing thresholds: {:?}", self.signing_thresholds)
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

    fn status_of(&self, participant: &ParticipantId, near_status: &'static str) -> &'static str {
        if self.supporters.contains(participant) {
            near_status
        } else {
            NOT_REGISTERED
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::foreign_chain_policy::SupportersByForeignChain;
    use crate::requests::leader_selection::test_utils::{self, ME, PEERS};
    use near_contract_transport::BlockHeight;
    use near_mpc_contract_interface::types as dtos;
    use tokio::sync::watch;

    #[test]
    fn debug_fmt__should_print_a_row_per_participant_and_a_column_per_foreign_chain() {
        // Given
        let supporters = SupportersByForeignChain::from([
            (
                dtos::ForeignChain::Bitcoin,
                test_utils::participant_set(&[0, 1, 2]),
            ),
            (
                dtos::ForeignChain::Ethereum,
                test_utils::participant_set(&[1, 2, 3]),
            ),
        ]);
        let (_supporters_sender, supporters) = watch::channel(supporters);
        let reader = test_utils::reader_connected_to(&[1, 2], supporters, 2);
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
            "Signing thresholds: {DomainId(0): SigningThreshold(2)}\n",
        );
        assert_eq!(debug_output, expected);
    }
}
