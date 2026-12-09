use std::collections::{BTreeMap, HashSet};

use rstest::rstest;
use tokio::sync::watch;

use super::*;
use crate::network::testing;
use crate::primitives::ParticipantId;
use crate::providers::verify_foreign_tx::read_rpc::testing::{self as read_rpc_testing, TestChain};

fn leader_queue_of_one_node() -> ReadRpcLeaderQueue {
    let me = ParticipantId::from_raw(1);
    let (_supporters_sender, supporters) = watch::channel(BTreeMap::from([(
        dtos::ForeignChain::Ethereum,
        HashSet::from([me]),
    )]));
    ReadRpcLeaderQueue::new(
        Clock::real(),
        testing::new_test_client(vec![me], me),
        ForeignChainLeadersRefiner::new(supporters, Some(1)),
    )
}

fn notify(leader_queue: &mut ReadRpcLeaderQueue, update: ReadRpcBlockUpdate) {
    leader_queue.notify_new_block(
        update.block_height,
        update.block_status,
        &update.requests,
        &update.responses,
    );
}

fn ids_to_attempt(leader_queue: &mut ReadRpcLeaderQueue) -> Vec<ReadRpcId> {
    let mut ids: Vec<ReadRpcId> = leader_queue
        .pending
        .get_requests_to_attempt()
        .iter()
        .map(|attempt| attempt.request.id)
        .collect();
    ids.sort();
    ids
}

#[rstest]
#[case::request_block(0, vec![])]
#[case::one_block_later(1, vec![])]
#[case::request_block_final(2, vec![read_rpc_testing::read_rpc_id(1)])]
fn read_rpc_leader_queue__should_offer_a_call_only_once_its_block_is_final(
    #[case] later_blocks: usize,
    #[case] expected: Vec<ReadRpcId>,
) {
    // Given
    let mut leader_queue = leader_queue_of_one_node();
    let mut chain = TestChain::new();
    notify(
        &mut leader_queue,
        chain.extend(vec![read_rpc_testing::read_rpc_request(1, 1, "a")], vec![]),
    );
    for _ in 0..later_blocks {
        notify(&mut leader_queue, chain.extend(vec![], vec![]));
    }

    // When
    let ids = ids_to_attempt(&mut leader_queue);

    // Then
    assert_eq!(ids, expected);
}

#[rstest]
#[case::no_response(vec![], 2, vec![read_rpc_testing::read_rpc_id(1), read_rpc_testing::read_rpc_id(2)])]
#[case::response_after_finality(vec![YieldId([2; 32])], 2, vec![read_rpc_testing::read_rpc_id(1)])]
#[case::response_at_finality(vec![YieldId([2; 32])], 1, vec![read_rpc_testing::read_rpc_id(1)])]
#[case::response_before_finality(vec![YieldId([2; 32])], 0, vec![read_rpc_testing::read_rpc_id(1)])]
fn read_rpc_leader_queue__should_stop_leading_once_a_response_lands(
    #[case] responses: Vec<YieldId>,
    #[case] response_block: usize,
    #[case] expected: Vec<ReadRpcId>,
) {
    // Given
    let mut leader_queue = leader_queue_of_one_node();
    let mut chain = TestChain::new();
    let calls = vec![
        read_rpc_testing::read_rpc_request(1, 1, "a"),
        read_rpc_testing::read_rpc_request(2, 2, "b"),
    ];
    notify(&mut leader_queue, chain.extend(calls, vec![]));
    for block in 0..3 {
        let block_responses = if block == response_block {
            responses.clone()
        } else {
            vec![]
        };
        notify(&mut leader_queue, chain.extend(vec![], block_responses));
    }

    // When
    let ids = ids_to_attempt(&mut leader_queue);

    // Then
    assert_eq!(ids, expected);
}
