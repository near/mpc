use chain_gateway::event_subscriber::block_events::BlockContext;
use mpc_primitives::domain::DomainId;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::YieldId;

use crate::indexer::handler::ReadRpcRequestFromChain;
use crate::types::FromChain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRpcRequest {
    pub id: ReadRpcId,
    pub receipt_id: CryptoHash,
    pub yield_id: YieldId,
    pub domain_id: DomainId,
    /// Height of the block that executed the `read_rpc` receipt.
    pub request_block_height: BlockHeight,
    pub timestamp_nanosec: u64,
    pub request: dtos::ForeignChainRpcRequest,
    pub expected_values: Vec<dtos::ExtractedValue>,
}

/// Identifies a `read_rpc` call by its yield callback receipt ID. Unlike [`YieldId`], a fork
/// cannot reuse this ID for another call.
pub type ReadRpcId = CryptoHash;

impl FromChain<ReadRpcRequestFromChain> for ReadRpcRequest {
    fn from_chain(chain_value: ReadRpcRequestFromChain, block: &BlockContext) -> Self {
        let ReadRpcRequestFromChain {
            read_rpc_id,
            receipt_id,
            yield_id,
            domain_id,
            request,
        } = chain_value;
        Self {
            id: read_rpc_id,
            receipt_id,
            yield_id,
            domain_id,
            request_block_height: block.height,
            timestamp_nanosec: block.timestamp_nanosec,
            request: request.request,
            expected_values: request.expected_values,
        }
    }
}
