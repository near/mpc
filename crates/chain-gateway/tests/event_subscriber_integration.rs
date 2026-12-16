#![expect(non_snake_case)]

use std::collections::BTreeMap;
use std::time::Duration;

use super::common::localnet::Localnet;
use crate::common::{accounts::TestAccount, localnet::LocalnetBuilder};
use chain_gateway::{
    BlockEventStream,
    event_subscriber::{
        IndexerStats,
        block_events::{
            BlockEventId, BlockUpdate, EventData, ExecutorFunctionCallSuccessWithPromiseData,
            ReceiverFunctionCallData,
        },
        metrics::{
            MPC_INDEXER_LATEST_BLOCK_HEIGHT, MPC_INDEXER_LATEST_BLOCK_TIMESTAMP_SECONDS,
            MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES,
        },
        recent_blocks_tracker::{LastKnownBlockStatus, LastKnownBlockStatuses},
        subscriber::{BlockEventSubscription, BlockEventSubscriptions},
    },
    transaction_sender::{SubmitFunctionCall, TransactionSigner},
};
use chain_gateway_test_contract::{
    args,
    consts::{PRIVATE_SET, SET_VALUE_IN_PROMISE, VIEW_VALUE},
};
use near_contract_transport::{Json, ViewArgs, ViewContract, WatchContractState};
use rstest::rstest;

const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

async fn recv_block_update(receiver: &mut tokio::sync::mpsc::Receiver<BlockUpdate>) -> BlockUpdate {
    tokio::time::timeout(EVENT_TIMEOUT, receiver.recv())
        .await
        .expect("expected a block update before timeout")
        .expect("expected a block update, channel closed")
}

struct ExecutorFunctionCallTest {
    test_account: TestAccount,
    contract_id: near_account_id::AccountId,
    localnet: Localnet,
    receiver: tokio::sync::mpsc::Receiver<BlockUpdate>,
    progress: tokio::sync::watch::Receiver<IndexerStats>,
    set_value_in_promise_event_id: BlockEventId,
}

async fn setup_executor_function_call_filter() -> ExecutorFunctionCallTest {
    let contract_id: near_account_id::AccountId = "test-contract.near".parse().unwrap();
    let mut subscriber = BlockEventSubscriptions::new(2);
    let set_value_in_promise_event_id = subscriber.subscribe(
        BlockEventSubscription::ExecutorFunctionCallSuccessWithPromise {
            transaction_outcome_executor_id: contract_id.clone(),
            method_name: SET_VALUE_IN_PROMISE.to_string(),
        },
    );

    let localnet = LocalnetBuilder::new().with_contract_id(contract_id.clone());
    let mut localnet = localnet
        .with_test_account("test-subscriber-sender.near".parse().unwrap())
        .with_event_subscriber(subscriber)
        .build()
        .await;
    let test_account = localnet.take_test_account();
    let BlockEventStream {
        updates: receiver,
        progress,
    } = localnet.take_block_event_stream();
    ExecutorFunctionCallTest {
        test_account,
        contract_id,
        localnet,
        receiver,
        progress,
        set_value_in_promise_event_id,
    }
}

/// Spins up a two-node localnet where the observer is started with a
/// [`BlockEventSubscriptions`] filtering for executor function calls.
/// Ensures happy path: successful calls are tracked.
#[tokio::test]
async fn block_event_stream__should_emit_an_update_when_the_call_succeeds_with_a_promise() {
    // Given: A subscription for tracking executions on contract_id.[`SET_VALUE_IN_PROMISE`]
    let ExecutorFunctionCallTest {
        test_account,
        contract_id,
        localnet,
        mut receiver,
        progress: _,
        set_value_in_promise_event_id,
    } = setup_executor_function_call_filter().await;
    let observer_gw = &localnet.observer.chain_gateway;

    // When: A transaction returning a promise succeeds
    let call = args::make_set_value_in_promise_args("succeeds", false);

    observer_gw
        .submit_function_call_tx(&test_account.signer, contract_id, call.clone())
        .await
        .unwrap();

    // Then: expect a matching block update
    let BlockUpdate { events, .. } = recv_block_update(&mut receiver).await;

    assert_eq!(events.len(), 1);

    let matched = events
        .iter()
        .find(|e| e.id == set_value_in_promise_event_id)
        .expect("expected executor event");

    let EventData::ExecutorFunctionCallSuccessWithPromise(
        ExecutorFunctionCallSuccessWithPromiseData {
            ref predecessor_id,
            ref args_raw,
            ..
        },
    ) = matched.event_data
    else {
        panic!("expected ExecutorFunctionCallSuccessWithPromise");
    };

    assert_eq!(
        *predecessor_id, test_account.account_id,
        "predecessor_id should match user account"
    );
    assert_eq!(*args_raw, call.args, "args must match");

    localnet.shutdown().await;
}

/// Ensures failure path: if spawning the promise fails, no executor event is logged.
#[tokio::test]
async fn block_event_stream__should_advance_progress_without_updates_when_the_promise_fails() {
    // Given: A subscription for tracking executions on contract_id.[`SET_VALUE_IN_PROMISE`]
    let ExecutorFunctionCallTest {
        test_account,
        contract_id,
        localnet,
        mut receiver,
        mut progress,
        set_value_in_promise_event_id: _,
    } = setup_executor_function_call_filter().await;
    let observer_gw = &localnet.observer.chain_gateway;

    // When:
    // A transaction calls contract.SET_VALUE_IN_PROMISE but the spawned promise fails.
    // Add a backmarker to not wait indefinitely or be subject to race conditions.
    let end_marker: &str = "if you read this, you can be sure that the spawned promise has failed";

    let call = args::make_spawn_promise_in_callback_args(false, end_marker);
    observer_gw
        .submit_function_call_tx(&test_account.signer, contract_id.clone(), call)
        .await
        .unwrap();

    let mut watch_value = observer_gw
        .view::<String, Json>(contract_id, ViewArgs::no_args(VIEW_VALUE))
        .subscribe()
        .await;

    let observed_end_marker = watch_value
        .wait_for(EVENT_TIMEOUT, |value| value == end_marker)
        .await
        .unwrap();

    drop(watch_value);
    tokio::time::timeout(
        EVENT_TIMEOUT,
        progress
            .wait_for(|stats| stats.last_processed_block_height > observed_end_marker.observed_at),
    )
    .await
    .expect("expected the streamer to pass the end marker's block before timeout")
    .expect("expected the streamer to stay alive");
    // close the localnet, such that we no longer get events
    localnet.shutdown().await;

    // Then: shutdown closes the channel; anything buffered would be an unexpected event.
    receiver
        .try_recv()
        .expect_err("expected channel to be empty");
    let observed_at = i64::try_from(u64::from(observed_end_marker.observed_at))
        .expect("block height must fit in i64");
    assert!(MPC_INDEXER_LATEST_BLOCK_HEIGHT.get() > observed_at);
    assert!(MPC_INDEXER_LATEST_BLOCK_TIMESTAMP_SECONDS.get() > 0);
    assert!(MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES.get() > 0);
}

struct ReceiverFunctionCallTest {
    test_account: TestAccount,
    contract_id: near_account_id::AccountId,
    contract_signer: TransactionSigner,
    localnet: Localnet,
    receiver: tokio::sync::mpsc::Receiver<BlockUpdate>,
    progress: tokio::sync::watch::Receiver<IndexerStats>,
    private_set_event_id: BlockEventId,
}

async fn setup_receiver_function_call_filter() -> ReceiverFunctionCallTest {
    setup_receiver_function_call_filter_with_buffer(1).await
}

async fn setup_receiver_function_call_filter_with_buffer(
    buffer_size: usize,
) -> ReceiverFunctionCallTest {
    let contract_id: near_account_id::AccountId = "test-contract.near".parse().unwrap();
    let mut subscriber = BlockEventSubscriptions::new(buffer_size);
    let private_set_event_id = subscriber.subscribe(BlockEventSubscription::ReceiverFunctionCall {
        receipt_receiver_id: contract_id.clone(),
        method_name: PRIVATE_SET.to_string(),
    });

    let mut localnet = LocalnetBuilder::new()
        .with_contract_id(contract_id.clone())
        .with_test_account("test-subscriber-sender.near".parse().unwrap())
        .with_event_subscriber(subscriber)
        .build()
        .await;
    let contract_signer =
        TransactionSigner::from_key(contract_id.clone(), localnet.contract.signing_key.clone());
    let BlockEventStream {
        updates: receiver,
        progress,
    } = localnet.take_block_event_stream();
    let test_account = localnet.take_test_account();
    ReceiverFunctionCallTest {
        test_account,
        contract_id,
        contract_signer,
        localnet,
        receiver,
        progress,
        private_set_event_id,
    }
}

/// Ensures [`ReceiverFunctionCall`] registers for private methods that return success.
#[tokio::test]
#[rstest]
#[case::successful_calls_will_be_logged(true)]
#[case::failed_calls_will_be_logged(false)]
async fn block_event_stream__should_report_whether_a_receiver_function_call_succeeded(
    #[case] expect_success: bool,
) {
    // Given: A subscription for tracking calls to the private contract_id.PRIVATE_SET
    let ReceiverFunctionCallTest {
        test_account: _,
        contract_id,
        contract_signer,
        localnet,
        mut receiver,
        progress: _,
        private_set_event_id,
    } = setup_receiver_function_call_filter().await;
    let observer_gw = &localnet.observer.chain_gateway;

    // When: the contract calls itself:
    let call = args::make_private_set_args("maybe it works, maybe it doesn't", expect_success);

    observer_gw
        .submit_function_call_tx(&contract_signer, contract_id, call)
        .await
        .unwrap();

    // Then: expect a matching block update
    let BlockUpdate { events, .. } = recv_block_update(&mut receiver).await;

    assert_eq!(events.len(), 1);

    let matched = events
        .iter()
        .find(|e| e.id == private_set_event_id)
        .expect("expected executor event");

    let EventData::ReceiverFunctionCall(ReceiverFunctionCallData { is_success, .. }) =
        matched.event_data
    else {
        panic!("expected ReceiverFunctionCall");
    };
    assert_eq!(is_success, expect_success);

    localnet.shutdown().await;
}

/// Ensures [`ReceiverFunctionCall`] for private methods called by non-contract
/// are registered but have an error (NEAR rejects: predecessor != contract).
#[tokio::test]
async fn block_event_stream__should_report_failure_when_another_account_calls_a_private_method() {
    // Given: A subscription for tracking calls to the private contract_id.PRIVATE_SET
    let ReceiverFunctionCallTest {
        test_account,
        contract_id,
        contract_signer: _,
        localnet,
        mut receiver,
        progress: _,
        private_set_event_id,
    } = setup_receiver_function_call_filter().await;
    let observer_gw = &localnet.observer.chain_gateway;

    // When: other than the contract calls it:
    let call = args::make_private_set_args("this will fail", true);

    observer_gw
        .submit_function_call_tx(&test_account.signer, contract_id, call)
        .await
        .unwrap();

    // Then: expect a matching block update
    let BlockUpdate { events, .. } = recv_block_update(&mut receiver).await;

    assert_eq!(events.len(), 1);

    let matched = events
        .iter()
        .find(|e| e.id == private_set_event_id)
        .expect("expected executor event");

    let EventData::ReceiverFunctionCall(ReceiverFunctionCallData { is_success, .. }) =
        matched.event_data
    else {
        panic!("expected ReceiverFunctionCall");
    };
    assert!(!is_success);

    localnet.shutdown().await;
}

/// Two `private_set` txs are submitted sequentially, with a `view_value` sync
/// between them to force the receipts into distinct blocks.
/// Each block is sent with its events and later reported as final by an update without events.
/// A full buffer drops an update, with or without events.
#[rstest]
#[case::buffer_fits_both_updates(4, vec![1, 0, 1, 0])]
#[case::buffer_drops_second_update_when_the_finality_update_fills_it(2, vec![1, 0])]
#[case::buffer_drops_finality_update_and_second_update_when_full(1, vec![1])]
#[tokio::test]
async fn block_event_stream__should_drop_updates_when_the_buffer_is_full(
    #[case] buffer_size: usize,
    #[case] expected_event_counts: Vec<usize>,
) {
    let ReceiverFunctionCallTest {
        test_account: _,
        contract_id,
        contract_signer,
        localnet,
        mut receiver,
        mut progress,
        private_set_event_id: _,
    } = setup_receiver_function_call_filter_with_buffer(buffer_size).await;
    let observer_gw = &localnet.observer.chain_gateway;

    let mut watch_value = observer_gw
        .view::<String, Json>(contract_id.clone(), ViewArgs::no_args(VIEW_VALUE))
        .subscribe()
        .await;

    for target in ["first", "second"] {
        let call = args::make_private_set_args(target, true);
        observer_gw
            .submit_function_call_tx(&contract_signer, contract_id.clone(), call)
            .await
            .unwrap();
        let observed_value = watch_value
            .wait_for(EVENT_TIMEOUT, |value| value == target)
            .await
            .unwrap();
        // The block of the tx must be processed before the test receives an update and frees a
        // slot of the buffer.
        tokio::time::timeout(
            EVENT_TIMEOUT,
            progress
                .wait_for(|stats| stats.last_processed_block_height > observed_value.observed_at),
        )
        .await
        .expect("expected the streamer to pass the block of the value before timeout")
        .expect("expected the streamer to stay alive");
    }
    drop(watch_value);

    let mut event_counts = Vec::new();
    for _ in 0..expected_event_counts.len() {
        event_counts.push(recv_block_update(&mut receiver).await.events.len());
    }
    assert_eq!(event_counts, expected_event_counts);
    receiver
        .try_recv()
        .expect_err("expected no further updates");

    localnet.shutdown().await;
}

#[tokio::test]
async fn block_event_stream__should_report_the_status_changes_of_a_sent_block() {
    // Given
    let ExecutorFunctionCallTest {
        test_account,
        contract_id,
        localnet,
        mut receiver,
        ..
    } = setup_executor_function_call_filter().await;
    let observer_gw = &localnet.observer.chain_gateway;

    // When: one tx that triggers an event and changes contract state.
    let target_value = "becomes-final";
    let call = args::make_set_value_in_promise_args(target_value, false);
    observer_gw
        .submit_function_call_tx(&test_account.signer, contract_id, call)
        .await
        .unwrap();

    // Then
    let BlockUpdate {
        context,
        block_status,
        changed_block_statuses,
        ..
    } = recv_block_update(&mut receiver).await;
    assert_eq!(
        (block_status, changed_block_statuses),
        (
            LastKnownBlockStatus::Canonical,
            LastKnownBlockStatuses::default()
        )
    );

    let finality_update = recv_block_update(&mut receiver).await;
    assert_eq!(
        (
            finality_update.changed_block_statuses,
            finality_update.events.len()
        ),
        (
            LastKnownBlockStatuses(BTreeMap::from([(
                context.hash,
                LastKnownBlockStatus::Final
            )])),
            0
        )
    );

    localnet.shutdown().await;
}
