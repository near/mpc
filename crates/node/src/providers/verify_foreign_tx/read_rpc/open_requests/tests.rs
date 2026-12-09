use futures::FutureExt as _;
use rstest::rstest;

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::providers::verify_foreign_tx::read_rpc::testing;
use crate::providers::verify_foreign_tx::read_rpc::testing::{
    START_HEIGHT, TestChain, read_rpc_id, read_rpc_request,
};

fn take_final_uninspected_ids(open: &OpenReadRpcRequests) -> Vec<ReadRpcId> {
    open.take_final_uninspected(usize::MAX)
        .iter()
        .map(InspectionTicket::id)
        .collect()
}

fn open_yield_id(open: &OpenReadRpcRequests, id: u8) -> Option<YieldId> {
    open.open_request(read_rpc_id(id))
        .map(|request| request.yield_id)
}

#[test]
fn open_read_rpc_requests__should_inspect_once_the_block_is_final() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![read_rpc_request(1, 1, "0x01")], vec![]));
    let before_final = take_final_uninspected_ids(&open);
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));

    // When
    let once_final = take_final_uninspected_ids(&open);
    let again = take_final_uninspected_ids(&open);

    // Then
    assert_eq!(before_final, vec![]);
    assert_eq!(once_final, vec![read_rpc_id(1)]);
    assert_eq!(again, vec![]);
}

#[test]
fn open_read_rpc_requests__should_queue_identical_requests_separately() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let first = read_rpc_request(1, 1, "0x01");
    let identical = read_rpc_request(2, 2, "0x01");
    open.notify_new_block(chain.extend(vec![first.clone(), identical], vec![]));

    // When
    open.notify_new_block(chain.extend(vec![], vec![first.yield_id]));

    // Then
    assert_eq!(open_yield_id(&open, 1), None);
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
}

#[test]
fn open_read_rpc_requests__should_skip_a_request_answered_before_its_block_is_final() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let request = read_rpc_request(1, 1, "0x01");
    open.notify_new_block(chain.extend(vec![request.clone()], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![request.yield_id]));

    // When
    open.notify_new_block(chain.extend(vec![], vec![]));

    // Then
    assert_eq!(take_final_uninspected_ids(&open), vec![]);
}

#[test]
fn open_read_rpc_requests__should_make_room_once_a_response_is_final() {
    // Given
    let open = OpenReadRpcRequests::with_limits(Limits {
        max_executions: 1,
        max_expected_value_bytes: usize::MAX,
    });
    let mut chain = TestChain::new();
    let answered = read_rpc_request(1, 1, "0x01");
    open.notify_new_block(chain.extend(vec![answered.clone()], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![answered.yield_id]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));

    // When
    open.notify_new_block(chain.extend(vec![read_rpc_request(2, 2, "0x01")], vec![]));

    // Then
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
}

#[test]
fn open_read_rpc_requests__should_close_a_request_once_its_window_ends() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![read_rpc_request(1, 1, "0x01")], vec![]));
    let last_open_height = START_HEIGHT + u64::from(REQUEST_EXPIRATION_BLOCKS) - 1;
    let head = chain.head.clone();
    open.notify_new_block(chain.add(&head, last_open_height, vec![], vec![]));
    let open_in_last_block = open_yield_id(&open, 1);

    // When
    open.notify_new_block(chain.extend(vec![], vec![]));

    // Then
    assert_eq!(open_in_last_block, Some(YieldId([1; 32])));
    assert_eq!(open_yield_id(&open, 1), None);
}

#[test]
fn open_read_rpc_requests__should_count_a_reindexed_block_once() {
    // Given
    let open = OpenReadRpcRequests::with_limits(Limits {
        max_executions: 2,
        max_expected_value_bytes: usize::MAX,
    });
    let mut chain = TestChain::new();
    let block = chain.extend(vec![read_rpc_request(1, 1, "0x01")], vec![]);
    open.notify_new_block(block.clone());
    open.notify_new_block(block);

    // When
    open.notify_new_block(chain.extend(vec![read_rpc_request(2, 2, "0x01")], vec![]));

    // Then
    assert_eq!(open_yield_id(&open, 1), Some(YieldId([1; 32])));
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
}

#[test]
fn open_read_rpc_requests__should_match_a_response_only_on_its_own_fork() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let fork_point = chain.head.clone();
    let height = fork_point.height();
    open.notify_new_block(chain.add(
        &fork_point,
        height + 1,
        vec![read_rpc_request(1, 9, "0x01")],
        vec![],
    ));
    let first_fork = chain.head.clone();
    open.notify_new_block(chain.add(
        &fork_point,
        height + 2,
        vec![read_rpc_request(2, 9, "0x02")],
        vec![],
    ));
    open.notify_new_block(chain.extend(vec![], vec![YieldId([9; 32])]));

    // When
    open.notify_new_block(chain.add(&first_fork, height + 4, vec![], vec![]));

    // Then
    assert_eq!(open_yield_id(&open, 1), Some(YieldId([9; 32])));
    assert_eq!(open_yield_id(&open, 2), None);
}

#[test]
fn open_read_rpc_requests__should_serve_the_execution_on_the_canonical_fork() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let fork_point = chain.head.clone();
    let height = fork_point.height();
    open.notify_new_block(chain.add(
        &fork_point,
        height + 1,
        vec![read_rpc_request(1, 1, "0x01")],
        vec![],
    ));
    let first_fork = chain.head.clone();
    open.notify_new_block(chain.add(
        &fork_point,
        height + 2,
        vec![read_rpc_request(1, 2, "0x01")],
        vec![],
    ));
    let on_second_fork = open_yield_id(&open, 1);

    // When
    open.notify_new_block(chain.add(&first_fork, height + 3, vec![], vec![]));

    // Then
    assert_eq!(on_second_fork, Some(YieldId([2; 32])));
    assert_eq!(open_yield_id(&open, 1), Some(YieldId([1; 32])));
}

#[rstest]
#[case::executions(Limits { max_executions: 1, max_expected_value_bytes: usize::MAX })]
#[case::expected_value_bytes(Limits {
    max_executions: usize::MAX,
    max_expected_value_bytes: expected_value_bytes(&read_rpc_request(1, 1, "0x01").expected_values),
})]
fn open_read_rpc_requests__should_refuse_requests_beyond_its_memory_bound(#[case] limits: Limits) {
    // Given
    let open = OpenReadRpcRequests::with_limits(limits);
    let mut chain = TestChain::new();

    // When
    open.notify_new_block(chain.extend(
        vec![
            read_rpc_request(1, 1, "0x01"),
            read_rpc_request(2, 2, "0x01"),
        ],
        vec![],
    ));

    // Then
    assert_eq!(open_yield_id(&open, 1), Some(YieldId([1; 32])));
    assert_eq!(open_yield_id(&open, 2), None);
}

fn large_request(id: u8) -> ReadRpcRequest {
    read_rpc_request(id, id, &"ab".repeat(1000))
}

#[test]
fn open_read_rpc_requests__should_evict_a_larger_request_to_admit_a_smaller_one() {
    // Given
    let open = OpenReadRpcRequests::with_limits(Limits {
        max_executions: usize::MAX,
        max_expected_value_bytes: 2 * expected_value_bytes(&large_request(1).expected_values),
    });
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![large_request(1), large_request(2)], vec![]));

    // When
    open.notify_new_block(chain.extend(
        vec![
            read_rpc_request(3, 3, "0x01"),
            read_rpc_request(4, 4, "0x01"),
        ],
        vec![],
    ));

    // Then
    assert_eq!(open_yield_id(&open, 1), None);
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
    assert_eq!(open_yield_id(&open, 3), Some(YieldId([3; 32])));
    assert_eq!(open_yield_id(&open, 4), Some(YieldId([4; 32])));
}

#[test]
fn open_read_rpc_requests__should_refuse_request_larger_than_all_tracked() {
    // Given
    let small = read_rpc_request(1, 1, "0x01");
    let open = OpenReadRpcRequests::with_limits(Limits {
        max_executions: usize::MAX,
        max_expected_value_bytes: 2 * expected_value_bytes(&small.expected_values),
    });
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![small, read_rpc_request(2, 2, "0x01")], vec![]));

    // When
    open.notify_new_block(chain.extend(vec![large_request(3)], vec![]));

    // Then
    assert_eq!(open_yield_id(&open, 1), Some(YieldId([1; 32])));
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
    assert_eq!(open_yield_id(&open, 3), None);
}

#[test]
fn open_read_rpc_requests__should_keep_outcome_from_last_started_inspection() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![read_rpc_request(1, 1, "0x01")], vec![]));
    let older = open.start_inspection(read_rpc_id(1)).unwrap();
    let newer = open.start_inspection(read_rpc_id(1)).unwrap();
    open.finish_inspection(newer, Some(ConclusiveOutcome::Verified));

    // When
    open.finish_inspection(older, Some(ConclusiveOutcome::Negative));

    // Then
    assert_eq!(
        open.latest_inspection(read_rpc_id(1)),
        Some(LatestInspection::Conclusive(ConclusiveOutcome::Verified))
    );
}

#[test]
fn open_read_rpc_requests__should_ignore_inspection_from_earlier_tracking() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let request = read_rpc_request(1, 1, "0x01");
    let request_block = chain.extend(vec![request.clone()], vec![]);
    open.notify_new_block(request_block.clone());
    let ticket = open.start_inspection(request.id).unwrap();
    open.notify_new_block(chain.extend(vec![], vec![request.yield_id]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(request_block);

    // When
    open.finish_inspection(ticket, Some(ConclusiveOutcome::Verified));

    // Then
    assert_eq!(
        open.latest_inspection(request.id),
        Some(LatestInspection::Pending)
    );
}

#[test]
fn open_read_rpc_requests__should_ignore_inspection_of_an_evicted_request() {
    // Given
    let open = OpenReadRpcRequests::with_limits(Limits {
        max_executions: usize::MAX,
        max_expected_value_bytes: expected_value_bytes(&large_request(1).expected_values),
    });
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![large_request(1)], vec![]));
    let ticket = open.start_inspection(read_rpc_id(1)).unwrap();
    open.notify_new_block(chain.extend(vec![read_rpc_request(2, 2, "0x01")], vec![]));

    // When
    open.finish_inspection(ticket, Some(ConclusiveOutcome::Verified));

    // Then
    assert_eq!(open.latest_inspection(read_rpc_id(1)), None);
    assert_eq!(open_yield_id(&open, 2), Some(YieldId([2; 32])));
}

fn open_requests_with_request_1(chain: &mut TestChain) -> OpenReadRpcRequests {
    let open = OpenReadRpcRequests::new();
    open.notify_new_block(chain.extend(vec![testing::read_rpc_request(1, 1, "0x01")], vec![]));
    open
}

#[tokio::test]
async fn wait_for_inspection__should_return_at_once_after_an_inspection_is_dropped() {
    // Given
    let mut chain = TestChain::new();
    let open = open_requests_with_request_1(&mut chain);
    drop(open.start_inspection(testing::read_rpc_id(1)));
    let far_deadline = Instant::now() + Duration::from_hours(1);

    // When
    let latest = open
        .wait_for_inspection(testing::read_rpc_id(1), far_deadline)
        .now_or_never();

    // Then
    assert_eq!(latest, Some(Some(LatestInspection::Pending)));
}

#[tokio::test(start_paused = true)]
async fn wait_for_inspection__should_stop_at_the_deadline_while_an_inspection_runs() {
    // Given
    let mut chain = TestChain::new();
    let open = open_requests_with_request_1(&mut chain);
    let _running = open.start_inspection(testing::read_rpc_id(1));
    let started = Instant::now();
    let deadline = started + Duration::from_secs(5);

    // When
    let latest = open
        .wait_for_inspection(testing::read_rpc_id(1), deadline)
        .await;

    // Then
    assert_eq!(
        (latest, started.elapsed()),
        (Some(LatestInspection::Pending), Duration::from_secs(5))
    );
}

#[tokio::test]
async fn wait_for_inspection__should_ignore_a_ticket_from_an_evicted_entry() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    let request = testing::read_rpc_request(1, 1, "0x01");
    let request_block = chain.extend(vec![request.clone()], vec![]);
    open.notify_new_block(request_block.clone());
    let earlier = open.start_inspection(request.id);
    open.notify_new_block(chain.extend(vec![], vec![request.yield_id]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(request_block);
    let _running = open.start_inspection(request.id);
    drop(earlier);
    let far_deadline = Instant::now() + Duration::from_hours(1);

    // When
    let latest = open
        .wait_for_inspection(request.id, far_deadline)
        .now_or_never();

    // Then
    assert_eq!(latest, None);
}
