use std::sync::Arc;

use chain_gateway::event_subscriber::block_events::BlockContext;
use chain_gateway::event_subscriber::recent_blocks_tracker::BlockStatusHandle;
use near_mpc_contract_interface::types::YieldId;
use tokio::sync::Semaphore;

use super::MpcClient;
use crate::indexer::handler::ReadRpcRequestFromChain;
use crate::providers::verify_foreign_tx::read_rpc::{
    ReadRpcBlockUpdate, inspect_at_finality, inspections_at_finality,
};
use crate::tracking::AutoAbortTaskCollection;
use crate::types::{FromChain, ReadRpcRequest};

impl MpcClient {
    pub(crate) fn notify_read_rpc_block(
        &self,
        block: &BlockContext,
        block_status: BlockStatusHandle,
        requests: Vec<ReadRpcRequestFromChain>,
        responses: Vec<YieldId>,
    ) {
        let requests = requests
            .into_iter()
            .map(|request| ReadRpcRequest::from_chain(request, block))
            .collect();
        self.verify_foreign_tx_provider
            .open_read_rpc_requests()
            .notify_new_block(ReadRpcBlockUpdate {
                block_hash: block.hash,
                block_height: block.height,
                block_status,
                requests,
                responses,
            });
    }

    pub(crate) fn spawn_read_rpc_inspections_at_finality(
        &self,
        permits: &Arc<Semaphore>,
        tasks: &mut AutoAbortTaskCollection<()>,
    ) {
        let provider = &self.verify_foreign_tx_provider;
        for inspection in inspections_at_finality(provider.open_read_rpc_requests(), permits) {
            let provider = provider.clone();
            tasks.spawn_checked("inspect read_rpc request at finality", async move {
                inspect_at_finality(
                    &provider.read_rpc_inspector(),
                    provider.open_read_rpc_requests(),
                    inspection,
                )
                .await;
                anyhow::Ok(())
            });
        }
    }
}
