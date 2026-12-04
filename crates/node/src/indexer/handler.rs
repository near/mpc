mod chain_block_update;
mod read_rpc;

pub use chain_block_update::{
    CKDArgs, CKDRequestFromChain, ChainBlockUpdate, SignArgs, SignatureRequestFromChain,
    VerifyForeignTxRequestFromChain,
};
pub use read_rpc::ReadRpcRequestFromChain;

use crate::indexer::stats::IndexerStats;
use crate::metrics;
use crate::types::CKDId;
use crate::types::SignatureId;
use crate::types::VerifyForeignTxId;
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
    FAIL_ON_TIMEOUT, READ_RPC, REQUEST_APP_PRIVATE_KEY, RETURN_CK_AND_CLEAN_STATE_ON_SUCCESS,
    RETURN_SIGNATURE_AND_CLEAN_STATE_ON_SUCCESS,
    RETURN_VERIFY_FOREIGN_TX_AND_CLEAN_STATE_ON_SUCCESS, SIGN, VERIFY_FOREIGN_TRANSACTION,
};
use near_mpc_contract_interface::types::CKDRequestArgs;
use near_mpc_contract_interface::types::VerifyForeignTransactionRequestArgs;
use near_mpc_crypto_types::ckd::CKDRequest;
use near_mpc_crypto_types::sign::SignRequestArgs;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

#[derive(Debug, Serialize, Deserialize, Clone)]
struct UnvalidatedSignArgs {
    request: SignRequestArgs,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct UnvalidatedCKDArgs {
    request: CKDRequestArgs,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct UnvalidatedVerifyForeignTxArgs {
    request: VerifyForeignTransactionRequestArgs,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum IndexedRequest {
    Signature(SignatureRequestFromChain),
    Ckd(CKDRequestFromChain),
    VerifyForeignTx(VerifyForeignTxRequestFromChain),
    ReadRpc(ReadRpcRequestFromChain),
}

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
    let mut read_rpc_requests = vec![];
    let mut completed_read_rpcs = vec![];

    for shard in streamer_message.shards {
        for outcome in shard.receipt_execution_outcomes {
            chain_gateway::event_subscriber::metrics::MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES
                .inc();
            let receipt = outcome.receipt.clone();
            let execution_outcome = outcome.execution_outcome.clone();

            match try_index_request(&receipt, &execution_outcome, mpc_contract_id) {
                Some(IndexedRequest::Signature(request)) => {
                    signature_requests.push(request);
                    metrics::MPC_NUM_SIGN_REQUESTS_INDEXED.inc();
                }
                Some(IndexedRequest::Ckd(request)) => {
                    ckd_requests.push(request);
                    metrics::MPC_NUM_CKD_REQUESTS_INDEXED.inc();
                }
                Some(IndexedRequest::VerifyForeignTx(request)) => {
                    verify_foreign_tx_requests.push(request);
                    metrics::MPC_NUM_VERIFY_FOREIGN_TX_REQUESTS_INDEXED.inc();
                }
                Some(IndexedRequest::ReadRpc(request)) => {
                    read_rpc_requests.push(request);
                    metrics::MPC_NUM_READ_RPC_REQUESTS_INDEXED.inc();
                }
                None => {}
            }

            let yield_ids = read_rpc::try_index_read_rpc_responses(
                &receipt,
                &execution_outcome,
                mpc_contract_id,
            );
            metrics::MPC_NUM_READ_RPC_RESPONSES_INDEXED
                .inc_by(u64::try_from(yield_ids.len()).unwrap_or(u64::MAX));
            completed_read_rpcs.extend(yield_ids);

            if let Some(request_id) = try_get_request_completion(&receipt, mpc_contract_id)
                && let Some((_, method_name)) = try_extract_function_call_args(&receipt)
            {
                match method_name.as_str() {
                    RETURN_SIGNATURE_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_signatures.push(request_id);
                        metrics::MPC_NUM_SIGN_RESPONSES_INDEXED.inc();
                    }
                    RETURN_CK_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_ckds.push(request_id);
                        metrics::MPC_NUM_CKD_RESPONSES_INDEXED.inc();
                    }
                    RETURN_VERIFY_FOREIGN_TX_AND_CLEAN_STATE_ON_SUCCESS => {
                        completed_verify_foreign_txs.push(request_id);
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
            read_rpc_requests,
            completed_read_rpcs,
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

fn try_index_request(
    receipt: &ReceiptView,
    execution_outcome: &ExecutionOutcomeWithIdView,
    mpc_contract_id: &AccountId,
) -> Option<IndexedRequest> {
    let next_receipt_id = try_extract_next_receipt_id(execution_outcome, mpc_contract_id)?;
    let (args, method_name) = try_extract_function_call_args(receipt)?;
    match method_name.as_str() {
        SIGN => {
            let (signature_id, sign_args) =
                try_get_sign_args(receipt, next_receipt_id, args, method_name)?;
            let predecessor_id = try_convert_predecessor_id(receipt, method_name)?;
            Some(IndexedRequest::Signature(SignatureRequestFromChain {
                signature_id,
                receipt_id: receipt.receipt_id,
                request: sign_args,
                predecessor_id,
            }))
        }
        REQUEST_APP_PRIVATE_KEY => {
            let (ckd_id, ckd_args) = try_get_ckd_args(receipt, next_receipt_id, args, method_name)?;
            Some(IndexedRequest::Ckd(CKDRequestFromChain {
                ckd_id,
                receipt_id: receipt.receipt_id,
                request: ckd_args,
            }))
        }
        VERIFY_FOREIGN_TRANSACTION => {
            let (verify_foreign_tx_id, verify_foreign_tx_args) =
                try_get_verify_foreign_tx_args(receipt, next_receipt_id, args, method_name)?;
            Some(IndexedRequest::VerifyForeignTx(
                VerifyForeignTxRequestFromChain {
                    verify_foreign_tx_id,
                    receipt_id: receipt.receipt_id,
                    request: verify_foreign_tx_args,
                },
            ))
        }
        READ_RPC => read_rpc::try_get_read_rpc_request(receipt, execution_outcome, args)
            .map(IndexedRequest::ReadRpc),
        _ => None,
    }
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

fn try_get_sign_args(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &String,
) -> Option<(SignatureId, SignArgs)> {
    let sign_args = match serde_json::from_slice::<'_, UnvalidatedSignArgs>(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    let request = sign_args.request;
    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?request,
        "indexed new `{}` function call", expected_name
    );
    Some((
        next_receipt_id,
        SignArgs {
            payload: request.payload,
            path: request.path,
            domain_id: request.domain_id,
        },
    ))
}

fn try_get_ckd_args(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &String,
) -> Option<(CKDId, CKDArgs)> {
    let ckd_args = match serde_json::from_slice::<'_, UnvalidatedCKDArgs>(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    let predecessor_id = try_convert_predecessor_id(receipt, expected_name)?;

    let ckd_request = CKDRequest::new(
        ckd_args.request.app_public_key,
        ckd_args.request.domain_id,
        &predecessor_id,
        &ckd_args.request.derivation_path,
    );

    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?ckd_request,
        "indexed new `{}` function call", expected_name
    );
    Some((
        next_receipt_id,
        CKDArgs {
            app_public_key: ckd_request.app_public_key,
            app_id: ckd_request.app_id,
            domain_id: ckd_request.domain_id,
        },
    ))
}

fn try_get_verify_foreign_tx_args(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &str,
) -> Option<(VerifyForeignTxId, VerifyForeignTransactionRequestArgs)> {
    let verify_foreign_tx_args = match serde_json::from_slice::<'_, UnvalidatedVerifyForeignTxArgs>(
        args,
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?verify_foreign_tx_args.request,
        "indexed new `{}` function call", expected_name
    );
    Some((
        next_receipt_id,
        VerifyForeignTransactionRequestArgs {
            request: verify_foreign_tx_args.request.request,
            domain_id: verify_foreign_tx_args.request.domain_id,
            payload_version: verify_foreign_tx_args.request.payload_version,
            expected_payload_hash: verify_foreign_tx_args.request.expected_payload_hash,
        },
    ))
}

fn try_get_request_completion(receipt: &ReceiptView, mpc_contract_id: &AccountId) -> Option<CKDId> {
    if receipt.receiver_id.as_str() != mpc_contract_id.as_str() {
        None
    } else {
        Some(receipt.receipt_id)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
