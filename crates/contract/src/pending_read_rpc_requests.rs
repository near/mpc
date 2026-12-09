use near_mpc_contract_interface::types::{
    BlockHeight, DomainId, ForeignChainRpcRequest, Hash256, YieldId,
};
use near_sdk::{near, store::LookupMap};

#[cfg(feature = "read-rpc")]
use near_mpc_contract_interface::types::{
    ForeignTxSignPayload, ForeignTxSignPayloadV2, ReadRpcOutcome,
};

#[cfg(feature = "read-rpc")]
use crate::errors::RequestError;
use crate::storage_keys::StorageKey;

#[cfg(feature = "read-rpc")]
const YIELD_ID_PREFIX: &[u8] = b"read_rpc";

#[near(serializers=[borsh])]
#[derive(Debug)]
pub(crate) struct PendingReadRpcRequests {
    /// Counter that the next [`YieldId`] comes from. It only goes up. Every
    /// migration must carry it over. A reused value gives two requests the
    /// same [`YieldId`].
    next_yield_counter: u64,
    by_yield_id: LookupMap<YieldId, PendingReadRpcRequest>,
}

#[near(serializers=[borsh])]
#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct PendingReadRpcRequest {
    pub(crate) request: ForeignChainRpcRequest,
    pub(crate) domain_id: DomainId,
    /// The expected values have no size cap, so the contract keeps only their hash.
    pub(crate) expected_values_hash: Hash256,
    pub(crate) request_block_height: BlockHeight,
}

impl Default for PendingReadRpcRequests {
    fn default() -> Self {
        Self {
            next_yield_counter: 0,
            by_yield_id: LookupMap::new(StorageKey::PendingReadRpcRequestsByYieldId),
        }
    }
}

#[cfg(feature = "read-rpc")]
impl PendingReadRpcRequests {
    pub(crate) fn take_next_yield_id(&mut self) -> YieldId {
        let counter = self.next_yield_counter;
        self.next_yield_counter = counter.checked_add(1).unwrap_or_else(|| {
            near_sdk::env::panic_str(&RequestError::YieldCounterOverflow.to_string())
        });
        let preimage = [YIELD_ID_PREFIX, &counter.to_le_bytes()].concat();
        YieldId(near_sdk::env::sha256_array(&preimage))
    }

    pub(crate) fn insert(&mut self, yield_id: YieldId, request: PendingReadRpcRequest) {
        self.by_yield_id.insert(yield_id, request);
    }

    pub(crate) fn remove(&mut self, yield_id: &YieldId) -> Option<PendingReadRpcRequest> {
        self.by_yield_id.remove(yield_id)
    }

    pub(crate) fn get(&self, yield_id: &YieldId) -> Option<&PendingReadRpcRequest> {
        self.by_yield_id.get(yield_id)
    }
}

#[cfg(feature = "read-rpc")]
impl PendingReadRpcRequest {
    pub(crate) fn payload_to_sign(
        &self,
        yield_id: YieldId,
        outcome: ReadRpcOutcome,
    ) -> ForeignTxSignPayload {
        ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
            request: self.request.clone(),
            expected_values_hash: self.expected_values_hash.clone(),
            request_block_height: self.request_block_height,
            yield_id,
            outcome,
        })
    }
}

#[cfg(all(
    test,
    any(feature = "read-rpc", feature = "__abi-generate"),
    not(target_arch = "wasm32")
))]
#[expect(non_snake_case)]
mod tests {
    use super::*;

    #[cfg(feature = "read-rpc")]
    #[test]
    fn take_next_yield_id__should_never_repeat() {
        // Given
        let mut requests = PendingReadRpcRequests::default();

        // When
        let yield_ids: std::collections::BTreeSet<YieldId> =
            (0..100).map(|_| requests.take_next_yield_id()).collect();

        // Then
        assert_eq!(yield_ids.len(), 100);
    }

    #[cfg(feature = "__abi-generate")]
    #[test]
    fn pending_read_rpc_request_borsh_schema__should_not_change() {
        let schema = borsh::schema::BorshSchemaContainer::for_type::<PendingReadRpcRequest>();
        insta::assert_debug_snapshot!(schema);
    }
}
