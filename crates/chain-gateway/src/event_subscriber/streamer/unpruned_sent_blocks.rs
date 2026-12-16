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
    use std::collections::BTreeMap;

    const TRACKED_BLOCK_HASH: CryptoHash = CryptoHash([1; 32]);
    const UNTRACKED_BLOCK_HASH: CryptoHash = CryptoHash([2; 32]);

    fn make_changed_block_statuses<const N: usize>(
        changed_block_statuses: [(CryptoHash, LastKnownBlockStatus); N],
    ) -> LastKnownBlockStatuses {
        LastKnownBlockStatuses(BTreeMap::from(changed_block_statuses))
    }

    #[test]
    fn prune_and_filter__should_keep_only_the_changes_to_blocks_that_need_tracking() {
        // Given
        let mut unpruned_sent_blocks = UnprunedSentBlocks::default();
        unpruned_sent_blocks.add(TRACKED_BLOCK_HASH, LastKnownBlockStatus::Canonical);

        // When
        let changed_block_statuses =
            unpruned_sent_blocks.prune_and_filter(make_changed_block_statuses([
                (UNTRACKED_BLOCK_HASH, LastKnownBlockStatus::Final),
                (TRACKED_BLOCK_HASH, LastKnownBlockStatus::Final),
            ]));

        // Then
        assert_eq!(
            changed_block_statuses,
            make_changed_block_statuses([(TRACKED_BLOCK_HASH, LastKnownBlockStatus::Final)])
        );
    }

    #[test]
    fn prune_and_filter__should_report_a_pruned_block_and_then_forget_it() {
        // Given
        let mut unpruned_sent_blocks = UnprunedSentBlocks::default();
        unpruned_sent_blocks.add(TRACKED_BLOCK_HASH, LastKnownBlockStatus::NotCanonical);

        // When
        let pruned_block_statuses = unpruned_sent_blocks.prune_and_filter(
            make_changed_block_statuses([(TRACKED_BLOCK_HASH, LastKnownBlockStatus::Pruned)]),
        );
        let later_block_statuses = unpruned_sent_blocks.prune_and_filter(
            make_changed_block_statuses([(TRACKED_BLOCK_HASH, LastKnownBlockStatus::Canonical)]),
        );

        // Then
        assert_eq!(
            (pruned_block_statuses, later_block_statuses),
            (
                make_changed_block_statuses([(TRACKED_BLOCK_HASH, LastKnownBlockStatus::Pruned)]),
                LastKnownBlockStatuses::default()
            )
        );
    }

    #[test]
    fn add__should_not_track_a_pruned_block() {
        // Given
        let mut unpruned_sent_blocks = UnprunedSentBlocks::default();

        // When
        unpruned_sent_blocks.add(UNTRACKED_BLOCK_HASH, LastKnownBlockStatus::Pruned);

        // Then
        let changed_block_statuses = unpruned_sent_blocks.prune_and_filter(
            make_changed_block_statuses([(UNTRACKED_BLOCK_HASH, LastKnownBlockStatus::Canonical)]),
        );
        assert_eq!(changed_block_statuses, LastKnownBlockStatuses::default());
    }
}
