//! ## Overview
//! This module stores the previous contract state—the one you want to migrate from.
//! The goal is to describe the data layout _exactly_ as it existed before.
//!
//! ## Guideline
//! In theory, you could copy-paste every struct from the specific commit you're migrating from.
//! However, this approach (a) requires manual effort from a developer and (b) increases the binary size.
//! A better approach: only copy the structures that have changed and import the rest from the existing codebase.

use borsh::{BorshDeserialize, BorshSerialize};
use mpc_primitives::hash::GenesisHash;
use near_mpc_contract_interface::types::{
    self as dtos, CKDRequest, SignatureRequest, VerifyForeignTransactionRequest, YieldIndex,
};
use near_sdk::{
    AccountId, require,
    store::{IterableMap, Lazy, LookupMap},
};

use crate::{
    config::Config,
    foreign_chains_metadata::ForeignChainsMetadata,
    node_migrations::NodeMigrations,
    primitives::{
        domain::AddDomainsVotes, threshold_votes::GovernanceThresholdParametersVotes,
        time::Timestamp,
    },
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
    config: OldConfig,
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
    fn from(old: MpcContract) -> Self {
        require!(
            matches!(old.protocol_state, ProtocolContractState::Running(_)),
            "Contract must be in running state when migrating."
        );

        crate::MpcContract {
            protocol_state: old.protocol_state,
            pending_signature_requests: old.pending_signature_requests,
            pending_ckd_requests: old.pending_ckd_requests,
            pending_verify_foreign_tx_requests: old.pending_verify_foreign_tx_requests,
            contract_update_votes: old.contract_update_votes,
            config: old.config.into(),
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
            // The `3.20.1` contract does not store when it last reshared.
            last_reshared_at: Timestamp::now(),
        }
    }
}

/// Shadow of the `3.20.1` [`Config`] layout.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
#[cfg_attr(test, derive(Default))]
struct OldConfig {
    key_event_timeout_blocks: dtos::BlockCount,
    tee_upgrade_deadline_duration_seconds: u64,
    apply_contract_update_tera_gas: u64,
    sign_call_gas_attachment_requirement_tera_gas: u64,
    ckd_call_gas_attachment_requirement_tera_gas: u64,
    return_signature_and_clean_state_on_success_call_tera_gas: u64,
    return_ck_and_clean_state_on_success_call_tera_gas: u64,
    fail_on_timeout_tera_gas: u64,
    fail_attestation_submission_tera_gas: u64,
    clean_tee_status_tera_gas: u64,
    clean_invalid_attestations_tera_gas: u64,
    cleanup_orphaned_node_migrations_tera_gas: u64,
    remove_non_participant_update_votes_tera_gas: u64,
    clean_foreign_chain_data_tera_gas: u64,
    remove_non_participant_tee_verifier_votes_tera_gas: u64,
    verifier_tera_gas: u64,
    resolve_verification_tera_gas: u64,
    launcher_hash_unused_ttl_seconds: u64,
    attestation_storage_fee_millinear: u64,
    migration_genesis_hash: Option<GenesisHash>,
}

impl From<OldConfig> for Config {
    fn from(old: OldConfig) -> Self {
        Config {
            key_event_timeout_blocks: old.key_event_timeout_blocks,
            tee_upgrade_deadline_duration_seconds: old.tee_upgrade_deadline_duration_seconds,
            apply_contract_update_tera_gas: old.apply_contract_update_tera_gas,
            sign_call_gas_attachment_requirement_tera_gas: old
                .sign_call_gas_attachment_requirement_tera_gas,
            ckd_call_gas_attachment_requirement_tera_gas: old
                .ckd_call_gas_attachment_requirement_tera_gas,
            return_signature_and_clean_state_on_success_call_tera_gas: old
                .return_signature_and_clean_state_on_success_call_tera_gas,
            return_ck_and_clean_state_on_success_call_tera_gas: old
                .return_ck_and_clean_state_on_success_call_tera_gas,
            fail_on_timeout_tera_gas: old.fail_on_timeout_tera_gas,
            fail_attestation_submission_tera_gas: old.fail_attestation_submission_tera_gas,
            clean_tee_status_tera_gas: old.clean_tee_status_tera_gas,
            clean_invalid_attestations_tera_gas: old.clean_invalid_attestations_tera_gas,
            cleanup_orphaned_node_migrations_tera_gas: old
                .cleanup_orphaned_node_migrations_tera_gas,
            remove_non_participant_update_votes_tera_gas: old
                .remove_non_participant_update_votes_tera_gas,
            clean_foreign_chain_data_tera_gas: old.clean_foreign_chain_data_tera_gas,
            remove_non_participant_tee_verifier_votes_tera_gas: old
                .remove_non_participant_tee_verifier_votes_tera_gas,
            verifier_tera_gas: old.verifier_tera_gas,
            resolve_verification_tera_gas: old.resolve_verification_tera_gas,
            launcher_hash_unused_ttl_seconds: old.launcher_hash_unused_ttl_seconds,
            attestation_storage_fee_millinear: old.attestation_storage_fee_millinear,
            key_refresh_period_seconds: Config::default().key_refresh_period_seconds,
            migration_genesis_hash: old.migration_genesis_hash,
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::state;
    use crate::storage_keys::StorageKey;
    use near_sdk::{test_utils::VMContextBuilder, testing_env};
    use rand::{SeedableRng, rngs::StdRng};
    use test_utils::contract_types;

    #[test]
    fn from__should_set_last_reshared_at_to_the_migration_time() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let migrated_at_seconds = 1_000_000;
        let old = MpcContract {
            protocol_state: ProtocolContractState::Running(state::test_utils::gen_running_state(
                1, &mut rng,
            )),
            pending_signature_requests: LookupMap::new(StorageKey::PendingSignatureRequestsV4),
            pending_ckd_requests: LookupMap::new(StorageKey::PendingCKDRequestsV3),
            pending_verify_foreign_tx_requests: LookupMap::new(
                StorageKey::PendingVerifyForeignTxRequestsV3,
            ),
            contract_update_votes: ContractUpdateVotes::default(),
            config: OldConfig::default(),
            tee_state: TeeState::default(),
            accept_requests: true,
            node_migrations: NodeMigrations::default(),
            foreign_chains: Lazy::new(
                StorageKey::ForeignChainMetadata,
                ForeignChainsMetadata::default(),
            ),
            tee_verifier_account_id: "verifier.near".parse().unwrap(),
            tee_verifier_votes: TeeVerifierVotes::default(),
            available_attestation_grants: IterableMap::new(StorageKey::AttestationGrants),
            parameters_votes: GovernanceThresholdParametersVotes::default(),
            genesis_hash: None,
            add_domains_votes: AddDomainsVotes::default(),
        };
        testing_env!(
            VMContextBuilder::new()
                .block_timestamp(migrated_at_seconds * 1_000_000_000)
                .build()
        );

        // When
        let migrated: crate::MpcContract = old.into();

        // Then
        assert_eq!(
            migrated.last_reshared_timestamp_seconds(),
            migrated_at_seconds
        );
    }

    #[test]
    fn config_from__should_keep_every_3_20_1_value() {
        // Given
        let config = Config {
            key_refresh_period_seconds: Config::default().key_refresh_period_seconds,
            ..Config::from(contract_types::dummy_config(1))
        };
        let old_config = OldConfig {
            key_event_timeout_blocks: config.key_event_timeout_blocks,
            tee_upgrade_deadline_duration_seconds: config.tee_upgrade_deadline_duration_seconds,
            apply_contract_update_tera_gas: config.apply_contract_update_tera_gas,
            sign_call_gas_attachment_requirement_tera_gas: config
                .sign_call_gas_attachment_requirement_tera_gas,
            ckd_call_gas_attachment_requirement_tera_gas: config
                .ckd_call_gas_attachment_requirement_tera_gas,
            return_signature_and_clean_state_on_success_call_tera_gas: config
                .return_signature_and_clean_state_on_success_call_tera_gas,
            return_ck_and_clean_state_on_success_call_tera_gas: config
                .return_ck_and_clean_state_on_success_call_tera_gas,
            fail_on_timeout_tera_gas: config.fail_on_timeout_tera_gas,
            fail_attestation_submission_tera_gas: config.fail_attestation_submission_tera_gas,
            clean_tee_status_tera_gas: config.clean_tee_status_tera_gas,
            clean_invalid_attestations_tera_gas: config.clean_invalid_attestations_tera_gas,
            cleanup_orphaned_node_migrations_tera_gas: config
                .cleanup_orphaned_node_migrations_tera_gas,
            remove_non_participant_update_votes_tera_gas: config
                .remove_non_participant_update_votes_tera_gas,
            clean_foreign_chain_data_tera_gas: config.clean_foreign_chain_data_tera_gas,
            remove_non_participant_tee_verifier_votes_tera_gas: config
                .remove_non_participant_tee_verifier_votes_tera_gas,
            verifier_tera_gas: config.verifier_tera_gas,
            resolve_verification_tera_gas: config.resolve_verification_tera_gas,
            launcher_hash_unused_ttl_seconds: config.launcher_hash_unused_ttl_seconds,
            attestation_storage_fee_millinear: config.attestation_storage_fee_millinear,
            migration_genesis_hash: config.migration_genesis_hash,
        };

        // When
        let migrated = Config::from(old_config);

        // Then
        assert_eq!(migrated, config);
    }
}
