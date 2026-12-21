use std::collections::HashSet;

use near_indexer_primitives::CryptoHash;

use crate::event_subscriber::recent_blocks_tracker::{
    LastKnownBlockStatus, LastKnownBlockStatuses,
};

#[derive(Default)]
pub(super) struct UnprunedSentBlocks {
    block_hashes: HashSet<CryptoHash>,
}

impl UnprunedSentBlocks {
    pub(super) fn add(&mut self, block_hash: CryptoHash, block_status: LastKnownBlockStatus) {
        if block_status != LastKnownBlockStatus::Pruned {
            self.block_hashes.insert(block_hash);
        }
    }

    pub(super) fn prune_and_filter(
        &mut self,
        mut changed_block_statuses: LastKnownBlockStatuses,
    ) -> LastKnownBlockStatuses {
        changed_block_statuses.retain(|block_hash, _| self.block_hashes.contains(block_hash));
        for (block_hash, changed_block_status) in changed_block_statuses.iter() {
            if *changed_block_status == LastKnownBlockStatus::Pruned {
                self.block_hashes.remove(block_hash);
            }
        }
        changed_block_statuses
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::UnprunedSentBlocks;
    use crate::event_subscriber::recent_blocks_tracker::{
        LastKnownBlockStatus, LastKnownBlockStatuses,
    };
    use near_indexer_primitives::CryptoHash;
    use rstest::rstest;
    use std::collections::BTreeMap;

    const ADDED_BLOCK_HASH: CryptoHash = CryptoHash([1; 32]);
    const NEVER_ADDED_BLOCK_HASH: CryptoHash = CryptoHash([2; 32]);

    fn make_changed_block_statuses<const N: usize>(
        changed_block_statuses: [(CryptoHash, LastKnownBlockStatus); N],
    ) -> LastKnownBlockStatuses {
        LastKnownBlockStatuses(BTreeMap::from(changed_block_statuses))
    }

    #[rstest]
    #[case::status_change_of_tracked_block(
        LastKnownBlockStatus::Canonical,
        LastKnownBlockStatus::Final,
        make_changed_block_statuses([(ADDED_BLOCK_HASH, LastKnownBlockStatus::Final)])
    )]
    #[case::pruning_of_tracked_block(
        LastKnownBlockStatus::NotCanonical,
        LastKnownBlockStatus::Pruned,
        make_changed_block_statuses([(ADDED_BLOCK_HASH, LastKnownBlockStatus::Pruned)])
    )]
    #[case::block_added_as_pruned(
        LastKnownBlockStatus::Pruned,
        LastKnownBlockStatus::Canonical,
        LastKnownBlockStatuses::default()
    )]
    fn prune_and_filter__should_forward_only_changes_of_tracked_blocks(
        #[case] added_status: LastKnownBlockStatus,
        #[case] changed_status: LastKnownBlockStatus,
        #[case] expected: LastKnownBlockStatuses,
    ) {
        // Given
        let mut unpruned_sent_blocks = UnprunedSentBlocks::default();
        unpruned_sent_blocks.add(ADDED_BLOCK_HASH, added_status);

        // When
        let forwarded_block_statuses =
            unpruned_sent_blocks.prune_and_filter(make_changed_block_statuses([
                (ADDED_BLOCK_HASH, changed_status),
                (NEVER_ADDED_BLOCK_HASH, LastKnownBlockStatus::Final),
            ]));

        // Then
        assert_eq!(forwarded_block_statuses, expected);
    }

    #[test]
    fn prune_and_filter__should_forget_a_block_after_reporting_it_pruned() {
        // Given
        let mut unpruned_sent_blocks = UnprunedSentBlocks::default();
        unpruned_sent_blocks.add(ADDED_BLOCK_HASH, LastKnownBlockStatus::NotCanonical);
        unpruned_sent_blocks.prune_and_filter(make_changed_block_statuses([(
            ADDED_BLOCK_HASH,
            LastKnownBlockStatus::Pruned,
        )]));

        // When
        let forwarded_block_statuses = unpruned_sent_blocks.prune_and_filter(
            make_changed_block_statuses([(ADDED_BLOCK_HASH, LastKnownBlockStatus::Canonical)]),
        );

        // Then
        assert_eq!(forwarded_block_statuses, LastKnownBlockStatuses::default());
    }
}
