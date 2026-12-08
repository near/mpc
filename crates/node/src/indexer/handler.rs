mod block_processor;
mod chain_block_update;
mod parse_contract_call;

pub use chain_block_update::{
    CKDRequestFromChain, ChainBlockUpdate, SignatureRequestFromChain,
    VerifyForeignTxRequestFromChain,
};

use crate::indexer::stats::IndexerStats;
use near_account_id::AccountId;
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
        let handled = block_processor::handle_message(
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
        block_processor::handle_message(
            streamer_message,
            Arc::clone(&stats),
            &mpc_contract_id,
            block_update_sender.clone(),
        )
        .await?;
    }

    Ok(())
}
