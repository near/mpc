mod chain_block_update;
mod parse_contract_call;

pub use chain_block_update::{
    CKDRequestFromChain, ChainBlockUpdate, SignatureRequestFromChain,
    VerifyForeignTxRequestFromChain,
};

use crate::indexer::stats::IndexerStats;
use crate::metrics;
use crate::types::{CKDId, SignatureId, VerifyForeignTxId};
use anyhow::Context;
use chain_gateway::account_id_compat;
use chain_gateway::event_subscriber::block_events::BlockContext;
use near_account_id::AccountId;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_indexer_primitives::types::FunctionArgs;
use near_indexer_primitives::views::{
    ActionView, ExecutionOutcomeWithIdView, ExecutionStatusView, ReceiptEnumView, ReceiptView,
};
use near_mpc_contract_interface::method_names::{
    FAIL_ON_TIMEOUT, REQUEST_APP_PRIVATE_KEY, RETURN_CK_AND_CLEAN_STATE_ON_SUCCESS,
    RETURN_SIGNATURE_AND_CLEAN_STATE_ON_SUCCESS,
    RETURN_VERIFY_FOREIGN_TX_AND_CLEAN_STATE_ON_SUCCESS, SIGN, VERIFY_FOREIGN_TRANSACTION,
};
use std::fmt;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

#[cfg(feature = "network-hardship-simulation")]
pub(crate) async fn listen_blocks(
    mut stream: tokio::sync::mpsc::Receiver<near_indexer_primitives::StreamerMessage>,
    stats: Arc<Mutex<IndexerStats>>,
    mpc_contract_id: AccountId,
    block_update_sender: mpsc::UnboundedSender<ChainBlockUpdate>,
    mut process_blocks_receiver: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    while let Some(streamer_message) = stream.recv().await {
        let handled = handle_message(
            streamer_message,
            Arc::clone(&stats),
            &mpc_contract_id,
            block_update_sender.clone(),
        )
        .await;
        while !*process_blocks_receiver.borrow() {
            process_blocks_receiver.changed().await?;
        }
        handled?;
    }
    Ok(())
}

#[cfg(not(feature = "network-hardship-simulation"))]
pub(crate) async fn listen_blocks(
    mut stream: tokio::sync::mpsc::Receiver<near_indexer_primitives::StreamerMessage>,
    stats: Arc<Mutex<IndexerStats>>,
    mpc_contract_id: AccountId,
    block_update_sender: mpsc::UnboundedSender<ChainBlockUpdate>,
) -> anyhow::Result<()> {
    while let Some(streamer_message) = stream.recv().await {
        handle_message(
            streamer_message,
            Arc::clone(&stats),
            &mpc_contract_id,
            block_update_sender.clone(),
        )
        .await?;
    }

    Ok(())
}

async fn handle_message(
    streamer_message: near_indexer_primitives::StreamerMessage,
    stats: Arc<Mutex<IndexerStats>>,
    mpc_contract_id: &AccountId,
    block_update_sender: mpsc::UnboundedSender<ChainBlockUpdate>,
) -> anyhow::Result<()> {
    let block_height = BlockHeight::new(streamer_message.block.header.height);

    let mut signature_requests = vec![];
    let mut completed_signatures = vec![];
    let mut ckd_requests = vec![];
    let mut completed_ckds = vec![];
    let mut verify_foreign_tx_requests = vec![];
    let mut completed_verify_foreign_txs = vec![];

    for shard in streamer_message.shards {
        for outcome in shard.receipt_execution_outcomes {
            chain_gateway::event_subscriber::metrics::MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES
                .inc();
            let receipt = outcome.receipt.clone();
            let execution_outcome = outcome.execution_outcome.clone();

            if let Some(next_receipt_id) =
                try_extract_next_receipt_id(&execution_outcome, mpc_contract_id)
                && let Some((args, method_name)) = try_extract_function_call_args(&receipt)
            {
                match method_name.as_str() {
                    SIGN => {
                        if let Some((signature_id, signature_request)) =
                            parse_contract_call::parse_sign_call(
                                &receipt,
                                next_receipt_id,
                                args,
                                method_name,
                            )
                        {
                            log_indexed_call(
                                &receipt,
                                next_receipt_id,
                                method_name,
                                &signature_request,
                            );
                            signature_requests.push(SignatureRequestFromChain {
                                signature_id,
                                receipt_id: receipt.receipt_id,
                                request: signature_request,
                            });
                            metrics::MPC_NUM_SIGN_REQUESTS_INDEXED.inc();
                        }
                    }
                    REQUEST_APP_PRIVATE_KEY => {
                        if let Some((ckd_id, ckd_request)) = parse_contract_call::parse_ckd_call(
                            &receipt,
                            next_receipt_id,
                            args,
                            method_name,
                        ) {
                            log_indexed_call(&receipt, next_receipt_id, method_name, &ckd_request);
                            ckd_requests.push(CKDRequestFromChain {
                                ckd_id,
                                receipt_id: receipt.receipt_id,
                                request: ckd_request,
                            });
                            metrics::MPC_NUM_CKD_REQUESTS_INDEXED.inc();
                        }
                    }
                    VERIFY_FOREIGN_TRANSACTION => {
                        if let Some((verify_foreign_tx_id, verify_foreign_tx_request)) =
                            parse_contract_call::parse_verify_foreign_tx_call(
                                next_receipt_id,
                                args,
                                method_name,
                            )
                        {
                            log_indexed_call(
                                &receipt,
                                next_receipt_id,
                                method_name,
                                &verify_foreign_tx_request,
                            );
                            verify_foreign_tx_requests.push(VerifyForeignTxRequestFromChain {
                                verify_foreign_tx_id,
                                receipt_id: receipt.receipt_id,
                                request: verify_foreign_tx_request,
                            });
                            metrics::MPC_NUM_VERIFY_FOREIGN_TX_REQUESTS_INDEXED.inc();
                        }
                    }
                    _ => {}
                }
            }

            if let Some(receipt_id) = try_get_request_completion(&receipt, mpc_contract_id)
                && let Some((_, method_name)) = try_extract_function_call_args(&receipt)
            {
                match method_name.as_str() {
                    RETURN_SIGNATURE_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_signatures.push(SignatureId::from(receipt_id));
                        metrics::MPC_NUM_SIGN_RESPONSES_INDEXED.inc();
                    }
                    RETURN_CK_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_ckds.push(CKDId::from(receipt_id));
                        metrics::MPC_NUM_CKD_RESPONSES_INDEXED.inc();
                    }
                    RETURN_VERIFY_FOREIGN_TX_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_verify_foreign_txs.push(VerifyForeignTxId::from(receipt_id));
                        metrics::MPC_NUM_VERIFY_FOREIGN_TX_RESPONSES_INDEXED.inc();
                    }
                    FAIL_ON_TIMEOUT => {
                        metrics::MPC_NUM_TIMEOUTS_INDEXED.inc();
                    }
                    _ => {}
                }
            }
        }
    }

    chain_gateway::event_subscriber::metrics::MPC_INDEXER_LATEST_BLOCK_HEIGHT
        .set(i64::try_from(u64::from(block_height)).unwrap_or(i64::MAX));
    chain_gateway::event_subscriber::metrics::MPC_INDEXER_LATEST_BLOCK_TIMESTAMP_SECONDS.set(
        i64::try_from(streamer_message.block.header.timestamp_nanosec / 1_000_000_000)
            .unwrap_or(i64::MAX),
    );

    block_update_sender
        .send(ChainBlockUpdate {
            block: BlockContext {
                hash: streamer_message.block.header.hash,
                height: streamer_message.block.header.height.into(),
                prev_hash: streamer_message.block.header.prev_hash,
                last_final_block: streamer_message.block.header.last_final_block,
                timestamp_nanosec: streamer_message.block.header.timestamp_nanosec,
            },
            signature_requests,
            completed_signatures,
            ckd_requests,
            completed_ckds,
            verify_foreign_tx_requests,
            completed_verify_foreign_txs,
        })
        .inspect_err(|err| {
            tracing::error!(target: "mpc", %err, "error sending block update to mpc node");
        })
        .context("Channel is closed. Could not send block update from indexer to the update.")?;

    let mut stats_lock = stats.lock().await;
    stats_lock.blocks_processed_count += 1;
    stats_lock.last_processed_block_height = block_height;
    drop(stats_lock);
    Ok(())
}

fn log_indexed_call(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    method_name: &str,
    request: &impl fmt::Debug,
) {
    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?request,
        "indexed new `{}` function call", method_name
    );
}

fn try_extract_function_call_args(receipt: &ReceiptView) -> Option<(&FunctionArgs, &String)> {
    let ReceiptEnumView::Action { ref actions, .. } = receipt.receipt else {
        return None;
    };
    if actions.len() != 1 {
        return None;
    }
    let ActionView::FunctionCall {
        ref method_name,
        ref args,
        ..
    } = actions[0]
    else {
        return None;
    };

    tracing::debug!(target: "mpc", "found `{}` function call", method_name);

    Some((args, method_name))
}

fn try_convert_predecessor_id(receipt: &ReceiptView, method_name: &str) -> Option<AccountId> {
    match account_id_compat::from_near_internal(&receipt.predecessor_id) {
        Ok(account_id) => Some(account_id),
        Err(err) => {
            tracing::error!(
                target: "mpc",
                %err,
                receipt_id = %receipt.receipt_id,
                predecessor_id = %receipt.predecessor_id,
                "skipping `{method_name}`: predecessor is not a valid account ID for this \
                 workspace's `near-account-id`",
            );
            chain_gateway::event_subscriber::metrics::MPC_INDEXER_NUM_UNCONVERTIBLE_PREDECESSOR_IDS
                .inc();
            None
        }
    }
}

/// If the executor for `execution_outcome` matches `expected_executor_id`,
/// then return the SuccessReceiptId if existing. Otherwise, return None.
fn try_extract_next_receipt_id(
    execution_outcome: &ExecutionOutcomeWithIdView,
    expected_executor_id: &AccountId,
) -> Option<CryptoHash> {
    let outcome = &execution_outcome.outcome;
    if outcome.executor_id.as_str() != expected_executor_id.as_str() {
        return None;
    }
    let ExecutionStatusView::SuccessReceiptId(next_receipt_id) = outcome.status else {
        return None;
    };
    Some(next_receipt_id)
}

fn try_get_request_completion(
    receipt: &ReceiptView,
    mpc_contract_id: &AccountId,
) -> Option<CryptoHash> {
    if receipt.receiver_id.as_str() != mpc_contract_id.as_str() {
        None
    } else {
        Some(receipt.receipt_id)
    }
}
