#![doc = include_str!("../README.md")]

pub mod api;
pub mod config;
pub mod crypto_shared;
pub mod errors;
pub mod foreign_chain_rpc;
pub mod foreign_chains_metadata;
pub mod node_migrations;
pub mod primitives;
pub mod state;
pub mod storage_keys;
pub mod tee;
pub mod update;
#[cfg(feature = "dev-utils")]
pub mod utils;

pub mod v3_19_0_state;

#[cfg(feature = "bench-contract-methods")]
mod bench;
mod dto_mapping;
#[cfg(feature = "read-rpc")]
mod events;
mod pending_read_rpc_requests;
mod pending_requests;
#[cfg(feature = "sandbox-test-methods")]
mod sandbox_test_methods;

/// Re-export of the fan-out cap so sandbox tests can lock against the same source of
/// truth as the contract rather than duplicating the literal.
#[cfg(feature = "sandbox-test-methods")]
pub use crate::pending_requests::MAX_PENDING_REQUEST_FAN_OUT;

use crate::{
    foreign_chains_metadata::ForeignChainsMetadata,
    pending_read_rpc_requests::PendingReadRpcRequests, primitives::domain::AddDomainsVotes,
    primitives::threshold_votes::GovernanceThresholdParametersVotes, tee::tee_state::TeeState,
    tee::verifier_votes::TeeVerifierVotes, update::ContractUpdateVotes,
};
use config::Config;
use mpc_primitives::hash::GenesisHash;
use near_mpc_contract_interface::types::{
    CKDRequest, SignatureRequest, VerifyForeignTransactionRequest, YieldIndex,
};

use near_sdk::{
    AccountId, env, near,
    store::{IterableMap, Lazy, LookupMap},
};
use node_migrations::NodeMigrations;

use state::ProtocolContractState;

#[near(contract_state)]
#[derive(Debug)]
pub struct MpcContract {
    protocol_state: ProtocolContractState,
    pending_signature_requests: LookupMap<SignatureRequest, Vec<YieldIndex>>,
    pending_ckd_requests: LookupMap<CKDRequest, Vec<YieldIndex>>,
    pending_verify_foreign_tx_requests: LookupMap<VerifyForeignTransactionRequest, Vec<YieldIndex>>,
    contract_update_votes: ContractUpdateVotes,
    config: Config,
    tee_state: TeeState,
    accept_requests: bool,
    node_migrations: NodeMigrations,
    foreign_chains: Lazy<ForeignChainsMetadata>,
    /// The verifier contract account trusted for DCAP verification. An
    /// [`Attestation::Dstack`](mpc_attestation::attestation::Attestation::Dstack) submission
    /// offloads quote verification to this account.
    tee_verifier_account_id: AccountId,
    tee_verifier_votes: TeeVerifierVotes,
    /// A row is removed at zero, so the map holds no entry for an account with none.
    available_attestation_grants: IterableMap<AccountId, u32>,
    /// Pending votes for new parameters; storage-backed, so kept outside [`ProtocolContractState`].
    parameters_votes: GovernanceThresholdParametersVotes,
    /// Genesis hash of the chain this contract runs on, which a contract cannot read from its
    /// environment. The launcher compose carries it, so that TEE nodes follow no other chain.
    /// [`None`] if the contract was migrated on a chain other than mainnet or testnet, until a
    /// config update provides [`Config::migration_genesis_hash`]. While it is [`None`], the
    /// launcher refuses to start its TEE nodes.
    // TODO(#5267): require the genesis hash once every contract has one
    genesis_hash: Option<GenesisHash>,
    /// Pending votes to add domains; storage-backed, so kept outside [`ProtocolContractState`].
    add_domains_votes: AddDomainsVotes,
    pending_read_rpc_requests: PendingReadRpcRequests,
}

impl Default for MpcContract {
    fn default() -> Self {
        env::panic_str("Calling default not allowed.");
    }
}

#[cfg(all(test, feature = "__abi-generate", not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn mpc_contract_borsh_schema_has_not_changed() {
        let schema = borsh::schema::BorshSchemaContainer::for_type::<MpcContract>();
        insta::assert_debug_snapshot!(schema);
    }
}
