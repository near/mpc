use crate::primitives::ParticipantId;
use near_contract_transport::BlockHeight;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The reference height is the height that a majority of alive participants has reached. Peers
/// self-report their heights, and the majority keeps a minority of them from raising the
/// reference height so far that every honest participant looks stale. Our own height is only
/// one of the inputs, not a floor, so that nodes with the same view of the heights agree on the
/// leader candidates.
pub(super) fn reference_height(
    alive_participants: &BTreeSet<ParticipantId>,
    indexer_heights: &BTreeMap<ParticipantId, BlockHeight>,
) -> BlockHeight {
    let alive_heights = alive_participants
        .iter()
        .map(|participant| height_of(indexer_heights, participant));
    majority_height(alive_heights).unwrap_or(BlockHeight::new(0))
}

pub(super) fn height_of(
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

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use near_contract_transport::BlockHeight;
    use rstest::rstest;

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
}
