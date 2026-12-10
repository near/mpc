use near_mpc_contract_interface::types::{
    BlockHeight, DomainId, ForeignChainRpcRequest, Hash256, YieldId,
};
use near_sdk::{near, store::LookupMap};

use crate::storage_keys::StorageKey;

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

#[cfg(all(test, feature = "__abi-generate", not(target_arch = "wasm32")))]
#[expect(non_snake_case)]
mod tests {
    use super::*;

    #[test]
    fn pending_read_rpc_request_borsh_schema__should_not_change() {
        let schema = borsh::schema::BorshSchemaContainer::for_type::<PendingReadRpcRequest>();
        insta::assert_debug_snapshot!(schema);
    }
}
