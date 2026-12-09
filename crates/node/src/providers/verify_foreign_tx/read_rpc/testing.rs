use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chain_gateway::event_subscriber::recent_blocks_tracker::RecentBlocksTracker;
use chain_gateway::event_subscriber::recent_blocks_tracker::test_utils::{
    TestBlock, TestBlockMaker,
};
use mpc_primitives::domain::DomainId;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::YieldId;

use super::inspection::InspectReadRpc;
use super::node_outcome::{CannotInspect, NodeOutcome};
use super::open_requests::ReadRpcBlockUpdate;
use crate::providers::verify_foreign_tx::sign::NoRpcQuorumError;
use crate::requests::queue::REQUEST_EXPIRATION_BLOCKS;
use crate::types::{ReadRpcId, ReadRpcRequest};

pub(crate) const START_HEIGHT: u64 = 1000;

/// Equal `id` values model executions of the same call. Different `id` values with equal
/// `log_data` model separate calls with the same [`ReadRpcRequest::request`] and
/// [`ReadRpcRequest::expected_values`].
pub(crate) fn read_rpc_request(id: u8, yield_id: u8, log_data: &str) -> ReadRpcRequest {
    ReadRpcRequest {
        id: read_rpc_id(id),
        receipt_id: CryptoHash([id; 32]),
        yield_id: YieldId([yield_id; 32]),
        domain_id: DomainId(0),
        request_block_height: BlockHeight::new(START_HEIGHT),
        timestamp_nanosec: 0,
        request: dtos::ForeignChainRpcRequest::Ethereum(dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([0xab; 32]),
            extractors: [dtos::EvmExtractor::Log { log_index: 1 }].into(),
            finality: dtos::EvmFinality::Finalized,
        }),
        expected_values: vec![dtos::ExtractedValue::EvmExtractedValue(
            dtos::EvmExtractedValue::Log(dtos::EvmLog {
                removed: false,
                log_index: 1,
                transaction_index: 2,
                transaction_hash: dtos::Hash256([0xab; 32]),
                block_hash: dtos::Hash256([0xef; 32]),
                block_number: 3,
                address: dtos::Hash160([0x04; 20]),
                data: log_data.to_string(),
                topics: vec![],
            }),
        )],
    }
}

pub(crate) fn read_rpc_id(id: u8) -> ReadRpcId {
    CryptoHash([id; 32])
}

/// Owns [`RecentBlocksTracker`] to keep issued block status handles valid.
pub(crate) struct TestChain {
    tracker: RecentBlocksTracker,
    pub(crate) head: Arc<TestBlock>,
}

impl TestChain {
    pub(crate) fn new() -> Self {
        let mut tracker = RecentBlocksTracker::new(REQUEST_EXPIRATION_BLOCKS);
        let head = TestBlockMaker::new().block(START_HEIGHT - 1);
        tracker.add_block(&head.to_block_view());
        Self { tracker, head }
    }

    pub(crate) fn extend(
        &mut self,
        requests: Vec<ReadRpcRequest>,
        responses: Vec<YieldId>,
    ) -> ReadRpcBlockUpdate {
        let parent = self.head.clone();
        self.add(&parent, parent.height() + 1, requests, responses)
    }

    /// Sets [`ReadRpcRequest::request_block_height`] on each request to `height`. A block higher
    /// than [`Self::head`] becomes the new canonical head.
    pub(crate) fn add(
        &mut self,
        parent: &Arc<TestBlock>,
        height: u64,
        requests: Vec<ReadRpcRequest>,
        responses: Vec<YieldId>,
    ) -> ReadRpcBlockUpdate {
        let block = parent.descendant(height);
        let context = block.to_block_view();
        let block_status = self.tracker.add_block(&context).block_status;
        if height > self.head.height() {
            self.head = block;
        }
        ReadRpcBlockUpdate {
            block_hash: context.hash,
            block_height: context.height,
            block_status,
            requests: requests
                .into_iter()
                .map(|request| ReadRpcRequest {
                    request_block_height: context.height,
                    ..request
                })
                .collect(),
            responses,
        }
    }
}

pub(crate) struct FakeInspector {
    inspection: Inspection,
    calls: AtomicUsize,
}

#[derive(Clone, Copy)]
pub(crate) enum Inspection {
    Finds(NodeOutcome),
    CannotInspect,
}

impl FakeInspector {
    pub(crate) fn new(inspection: Inspection) -> Self {
        Self {
            inspection,
            calls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl InspectReadRpc for FakeInspector {
    async fn inspect_read_rpc(
        &self,
        request: &ReadRpcRequest,
    ) -> Result<NodeOutcome, CannotInspect> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match self.inspection {
            Inspection::Finds(outcome) => Ok(outcome),
            Inspection::CannotInspect => Err(CannotInspect::NoRpcQuorum(
                NoRpcQuorumError::NotConfigured {
                    chain: request.request.chain(),
                },
            )),
        }
    }
}
