use std::collections::HashMap;
use std::sync::Arc;

use chain_gateway::event_subscriber::block_events::BlockContext;
use chain_gateway::event_subscriber::recent_blocks_tracker::BlockStatusHandle;
use mpc_primitives::domain::DomainId;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::call_args::ReadRpcRespondArgs;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::YieldId;
use near_time::Clock;
use tokio::sync::Semaphore;

use super::MpcClient;
use crate::foreign_chain_policy::ForeignChainLeadersRefiner;
use crate::indexer::handler::ReadRpcRequestFromChain;
use crate::indexer::tx_sender::TransactionSender;
use crate::network::MeshNetworkClient;
use crate::providers::verify_foreign_tx::read_rpc::{
    self, ReadRpcBlockUpdate, inspect_at_finality, inspections_at_finality,
};
use crate::requests::queue::{PendingRequests, REQUEST_EXPIRATION_BLOCKS};
use crate::tracking::AutoAbortTaskCollection;
use crate::types::{
    FromChain, ReadRpcId, ReadRpcRequest, Request, RequestId, RequestType, RequestsUpdate,
};

pub(crate) struct ReadRpcLeaderQueue {
    clock: Clock,
    pending: PendingRequests<
        QueuedReadRpc,
        ReadRpcRespondArgs,
        Arc<MeshNetworkClient>,
        ForeignChainLeadersRefiner,
    >,
    /// Responses carry only a [`YieldId`]. A fork can give one [`YieldId`] to more than one
    /// call.
    calls_by_yield: HashMap<YieldId, Vec<IndexedCall>>,
    /// The first attempt reuses the inspection at finality. [`PendingRequests`] receives a call
    /// only after its block is final.
    awaiting_finality: Vec<CallAwaitingFinality>,
}

struct CallAwaitingFinality {
    call: QueuedReadRpc,
    block_height: BlockHeight,
    block_status: BlockStatusHandle,
    /// A response can land before this node sees the call's block as final.
    responses: Vec<IndexedBlock>,
}

/// [`OpenReadRpcRequests`](crate::providers::verify_foreign_tx::read_rpc::OpenReadRpcRequests)
/// keeps the full [`ReadRpcRequest`].
#[derive(Debug, Clone)]
struct QueuedReadRpc {
    id: ReadRpcId,
    receipt_id: CryptoHash,
    domain_id: DomainId,
    chain: dtos::ForeignChain,
    timestamp_nanosec: u64,
}

struct IndexedBlock {
    block_height: BlockHeight,
    block_status: BlockStatusHandle,
}

struct IndexedCall {
    id: ReadRpcId,
    request_block_height: BlockHeight,
}

impl MpcClient {
    pub(crate) fn notify_read_rpc_block(
        &self,
        leader_queue: &mut ReadRpcLeaderQueue,
        block: &BlockContext,
        block_status: BlockStatusHandle,
        requests: Vec<ReadRpcRequestFromChain>,
        responses: Vec<YieldId>,
    ) {
        let requests: Vec<ReadRpcRequest> = requests
            .into_iter()
            .map(|request| ReadRpcRequest::from_chain(request, block))
            .collect();
        leader_queue.notify_new_block(block.height, block_status.clone(), &requests, &responses);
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

    pub(crate) fn spawn_read_rpc_leaders(
        &self,
        leader_queue: &mut ReadRpcLeaderQueue,
        chain_txn_sender: &(impl TransactionSender + 'static),
        tasks: &mut AutoAbortTaskCollection<()>,
    ) {
        for attempt in leader_queue.pending.get_requests_to_attempt() {
            let provider = self.verify_foreign_tx_provider.clone();
            let chain_txn_sender = chain_txn_sender.clone();
            let clock = leader_queue.clock.clone();
            tasks.spawn_checked(
                &format!("leader for read_rpc request {}", attempt.request.id),
                async move {
                    read_rpc::lead_read_rpc(
                        &provider.read_rpc_inspector(),
                        provider.open_read_rpc_requests(),
                        provider.as_ref(),
                        &attempt.computation_progress,
                        attempt.request.id,
                        &chain_txn_sender,
                        &clock,
                    )
                    .await
                },
            );
        }
    }
}

impl ReadRpcLeaderQueue {
    pub(crate) fn new(
        clock: Clock,
        network_client: Arc<MeshNetworkClient>,
        leaders_refiner: ForeignChainLeadersRefiner,
    ) -> Self {
        Self {
            clock: clock.clone(),
            pending: PendingRequests::new(
                clock,
                network_client.all_participant_ids(),
                network_client.my_participant_id(),
                network_client,
            )
            .with_eligible_leaders_refiner(leaders_refiner),
            calls_by_yield: HashMap::new(),
            awaiting_finality: Vec::new(),
        }
    }

    fn notify_new_block(
        &mut self,
        block_height: BlockHeight,
        block_status: BlockStatusHandle,
        requests: &[ReadRpcRequest],
        responses: &[YieldId],
    ) {
        for request in requests {
            self.calls_by_yield
                .entry(request.yield_id)
                .or_default()
                .push(IndexedCall {
                    id: request.id,
                    request_block_height: request.request_block_height,
                });
        }
        let completed_requests: Vec<RequestId> = responses
            .iter()
            .filter_map(|yield_id| self.calls_by_yield.get(yield_id))
            .flatten()
            .map(|call| RequestId::ReadRpc(call.id))
            .collect();
        self.calls_by_yield.retain(|_, calls| {
            calls.retain(|call| {
                call.request_block_height
                    .saturating_add(REQUEST_EXPIRATION_BLOCKS)
                    > block_height
            });
            !calls.is_empty()
        });
        self.awaiting_finality
            .extend(requests.iter().map(|request| CallAwaitingFinality {
                call: QueuedReadRpc::from(request),
                block_height,
                block_status: block_status.clone(),
                responses: Vec::new(),
            }));
        let (final_calls, awaiting_finality): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.awaiting_finality)
                .into_iter()
                .filter(|call| call.block_status.is_canonical().is_some())
                .partition(|call| call.block_status.is_final() == Some(true));
        self.awaiting_finality = awaiting_finality;
        self.awaiting_finality
            .iter_mut()
            .filter(|held| completed_requests.contains(&RequestId::ReadRpc(held.call.id)))
            .for_each(|held| {
                held.responses.push(IndexedBlock {
                    block_height,
                    block_status: block_status.clone(),
                })
            });
        for final_call in final_calls {
            let id = final_call.call.id;
            self.pending.notify_new_block(RequestsUpdate {
                requests: vec![final_call.call],
                completed_requests: Vec::new(),
                block_height: final_call.block_height,
                block_status: final_call.block_status,
            });
            for response in final_call.responses {
                self.pending.notify_new_block(RequestsUpdate {
                    requests: Vec::new(),
                    completed_requests: vec![RequestId::ReadRpc(id)],
                    block_height: response.block_height,
                    block_status: response.block_status,
                });
            }
        }
        self.pending.notify_new_block(RequestsUpdate {
            requests: Vec::new(),
            completed_requests,
            block_height,
            block_status,
        });
    }
}

impl From<&ReadRpcRequest> for QueuedReadRpc {
    fn from(request: &ReadRpcRequest) -> Self {
        Self {
            id: request.id,
            receipt_id: request.receipt_id,
            domain_id: request.domain_id,
            chain: request.request.chain(),
            timestamp_nanosec: request.timestamp_nanosec,
        }
    }
}

impl Request for QueuedReadRpc {
    fn get_id(&self) -> RequestId {
        RequestId::ReadRpc(self.id)
    }

    fn get_receipt_id(&self) -> CryptoHash {
        self.receipt_id
    }

    fn get_timestamp_nanosec(&self) -> u64 {
        self.timestamp_nanosec
    }

    fn get_domain_id(&self) -> DomainId {
        self.domain_id
    }

    fn get_foreign_chain(&self) -> Option<dtos::ForeignChain> {
        Some(self.chain)
    }

    fn get_type() -> RequestType {
        RequestType::ReadRpc
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
