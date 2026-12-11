//! ## Overview
//! This module stores the previous contract state—the one you want to migrate from.
//! The goal is to describe the data layout _exactly_ as it existed before.
//!
//! ## Guideline
//! In theory, you could copy-paste every struct from the specific commit you're migrating from.
//! However, this approach (a) requires manual effort from a developer and (b) increases the binary size.
//! A better approach: only copy the structures that have changed and import the rest from the existing codebase.

use std::collections::BTreeSet;

use borsh::{BorshDeserialize, BorshSerialize};
use mpc_primitives::hash::GenesisHash;
use near_mpc_contract_interface::types::{
    self as dtos, CKDRequest, SignatureRequest, VerifyForeignTransactionRequest, YieldIndex,
};
use near_sdk::{
    AccountId, env,
    store::{IterableMap, Lazy, LookupMap},
};

use crate::{
    config::Config,
    foreign_chains_metadata::ForeignChainsMetadata,
    node_migrations::NodeMigrations,
    primitives::{domain::AddDomainsVotes, threshold_votes::GovernanceThresholdParametersVotes},
    state::ProtocolContractState,
    tee::{tee_state::TeeState, verifier_votes::TeeVerifierVotes},
    update::ContractUpdateVotes,
};

/// Keep this module in sync with [`crate::MpcContract`]: the moment a field's borsh
/// layout diverges, shadow the old type here (see earlier `v*_state.rs` modules in git history
/// for examples) so state written by the `3.20.1` contract still deserializes during migration.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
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
    tee_verifier_account_id: AccountId,
    tee_verifier_votes: TeeVerifierVotes,
    available_attestation_grants: IterableMap<AccountId, u32>,
    parameters_votes: GovernanceThresholdParametersVotes,
    genesis_hash: Option<GenesisHash>,
    add_domains_votes: AddDomainsVotes,
}

impl From<MpcContract> for crate::MpcContract {
    fn from(mut old: MpcContract) -> Self {
        let ProtocolContractState::Running(running) = &old.protocol_state else {
            env::panic_str("Contract must be in running state when migrating.");
        };

        // `clean_foreign_chain_data` ran out of gas after past resharings and left these behind.
        let active_tls_keys: BTreeSet<dtos::Ed25519PublicKey> = running
            .participants()
            .participants()
            .iter()
            .map(|(_, _, info)| info.tls_public_key.clone())
            .collect();
        old.foreign_chains
            .get_mut()
            .remove_stale_configs(&active_tls_keys);

        crate::MpcContract {
            protocol_state: old.protocol_state,
            pending_signature_requests: old.pending_signature_requests,
            pending_ckd_requests: old.pending_ckd_requests,
            pending_verify_foreign_tx_requests: old.pending_verify_foreign_tx_requests,
            contract_update_votes: old.contract_update_votes,
            config: old.config,
            tee_state: old.tee_state,
            accept_requests: old.accept_requests,
            node_migrations: old.node_migrations,
            foreign_chains: old.foreign_chains,
            tee_verifier_account_id: old.tee_verifier_account_id,
            tee_verifier_votes: old.tee_verifier_votes,
            available_attestation_grants: old.available_attestation_grants,
            parameters_votes: old.parameters_votes,
            genesis_hash: old.genesis_hash,
            add_domains_votes: old.add_domains_votes,
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::primitives;
    use crate::state;
    use crate::storage_keys::StorageKey;
    use near_sdk::{test_utils::VMContextBuilder, testing_env};
    use rand::{SeedableRng, rngs::StdRng};

    fn old_contract(protocol_state: ProtocolContractState, config: Config) -> MpcContract {
        MpcContract {
            protocol_state,
            pending_signature_requests: LookupMap::new(StorageKey::PendingSignatureRequestsV4),
            pending_ckd_requests: LookupMap::new(StorageKey::PendingCKDRequestsV3),
            pending_verify_foreign_tx_requests: LookupMap::new(
                StorageKey::PendingVerifyForeignTxRequestsV3,
            ),
            contract_update_votes: ContractUpdateVotes::default(),
            config,
            tee_state: TeeState::default(),
            accept_requests: true,
            node_migrations: NodeMigrations::default(),
            foreign_chains: Lazy::new(
                StorageKey::ForeignChainMetadata,
                ForeignChainsMetadata::default(),
            ),
            tee_verifier_account_id: primitives::test_utils::bogus_tee_verifier_account_id(),
            tee_verifier_votes: TeeVerifierVotes::default(),
            available_attestation_grants: IterableMap::new(StorageKey::AttestationGrants),
            parameters_votes: GovernanceThresholdParametersVotes::default(),
            genesis_hash: None,
            add_domains_votes: AddDomainsVotes::default(),
        }
    }

    fn bitcoin_config() -> dtos::ForeignChainsConfig {
        BTreeSet::from([dtos::ForeignChain::Bitcoin]).into()
    }

    #[test]
    fn from__should_remove_foreign_chains_configs_of_non_participants() {
        // Given
        testing_env!(VMContextBuilder::new().build());
        let mut rng = StdRng::seed_from_u64(42);
        let running = state::test_utils::gen_running_state(1, &mut rng);
        let participant_tls_keys: Vec<dtos::Ed25519PublicKey> = running
            .participants()
            .participants()
            .iter()
            .map(|(_, _, info)| info.tls_public_key.clone())
            .collect();
        let mut old = old_contract(ProtocolContractState::Running(running), Config::default());
        let non_participant_tls_keys = [
            primitives::test_utils::bogus_ed25519_public_key(&mut rng),
            primitives::test_utils::bogus_ed25519_public_key(&mut rng),
        ];
        for tls_key in participant_tls_keys.iter().chain(&non_participant_tls_keys) {
            old.foreign_chains
                .get_mut()
                .register(tls_key.clone(), bitcoin_config());
        }

        // When
        let migrated: crate::MpcContract = old.into();

        // Then
        let expected: dtos::ForeignChainsConfigs = participant_tls_keys
            .into_iter()
            .map(|tls_key| (tls_key, bitcoin_config()))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into();
        assert_eq!(migrated.foreign_chains.get().snapshot_by_node(), expected);
    }

    #[test]
    fn from__should_keep_the_config_unchanged() {
        // Given
        testing_env!(VMContextBuilder::new().build());
        let mut rng = StdRng::seed_from_u64(42);
        let stored = Config {
            clean_foreign_chain_data_tera_gas: 9,
            cleanup_orphaned_node_migrations_tera_gas: 8,
            ..Default::default()
        };
        let old = old_contract(
            ProtocolContractState::Running(state::test_utils::gen_running_state(1, &mut rng)),
            stored.clone(),
        );

        // When
        let migrated: crate::MpcContract = old.into();

        // Then
        assert_eq!(migrated.config, stored);
    }
}
