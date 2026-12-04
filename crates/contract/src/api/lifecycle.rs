//! Contract lifecycle: initialization, state migration, and the top-level
//! state and config views.
#![expect(
    clippy::too_many_arguments,
    reason = "the `MpcContractExt::init_running` that near-sdk generates takes `self` on top of the arguments"
)]

use crate::config::Config;
use crate::dto_mapping::{IntoInterfaceType, TryIntoContractType};
use crate::errors::{DomainError, Error, InvalidState};
use crate::foreign_chains_metadata::ForeignChainsMetadata;
use crate::node_migrations::NodeMigrations;
use crate::pending_read_rpc_requests::PendingReadRpcRequests;
use crate::primitives::domain::{self, AddDomainsVotes, DomainRegistry};
use crate::primitives::key_state::{EpochId, Keyset};
use crate::primitives::threshold_votes::GovernanceThresholdParametersVotes;
use crate::primitives::thresholds::GovernanceThresholdParameters;
use crate::state::ProtocolContractState;
use crate::state::running::RunningContractState;
use crate::storage_keys::StorageKey;
use crate::tee::tee_state::TeeState;
use crate::tee::verifier_votes::TeeVerifierVotes;
use crate::update::ContractUpdateVotes;
use crate::{MpcContract, MpcContractExt, v3_19_0_state};
use mpc_primitives::hash::GenesisHash;
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::store::{IterableMap, Lazy, LookupMap};
use near_sdk::{AccountId, env, log, near, state::ContractState};

#[near]
impl MpcContract {
    #[handle_result]
    #[init]
    pub fn init(
        parameters: dtos::GovernanceThresholdParameters,
        tee_verifier_account_id: AccountId,
        genesis_hash: GenesisHash,
        init_config: Option<dtos::InitConfig>,
    ) -> Result<Self, Error> {
        let parameters: GovernanceThresholdParameters = parameters.try_into_contract_type()?;
        // Log participant count and hash - full parameters exceed NEAR's 16KB log limit at ~100 participants
        let params_hash = env::sha256_array(borsh::to_vec(&parameters).unwrap());
        log!(
            "init: signer={}, num_participants={}, parameters_hash={:?}, tee_verifier_account_id={}, genesis_hash={}, init_config={:?}",
            env::signer_account_id(),
            parameters.participants().count(),
            params_hash,
            tee_verifier_account_id,
            genesis_hash,
            init_config,
        );
        parameters.validate()?;

        let config: Config = init_config.map(Into::into).unwrap_or_default();

        Ok(Self {
            protocol_state: ProtocolContractState::Running(RunningContractState::new(
                DomainRegistry::default(),
                Keyset::new(EpochId::new(0), Vec::new()),
                parameters,
            )),
            pending_signature_requests: LookupMap::new(StorageKey::PendingSignatureRequestsV4),
            pending_ckd_requests: LookupMap::new(StorageKey::PendingCKDRequestsV3),
            pending_verify_foreign_tx_requests: LookupMap::new(
                StorageKey::PendingVerifyForeignTxRequestsV3,
            ),
            contract_update_votes: ContractUpdateVotes::default(),
            config,
            tee_state: TeeState::default(),
            // Frozen until every initial participant has an accepted attestation.
            accept_requests: false,
            node_migrations: NodeMigrations::default(),
            foreign_chains: Lazy::new(
                StorageKey::ForeignChainMetadata,
                ForeignChainsMetadata::default(),
            ),
            tee_verifier_account_id,
            tee_verifier_votes: TeeVerifierVotes::default(),
            available_attestation_grants: IterableMap::new(StorageKey::AttestationGrants),
            parameters_votes: GovernanceThresholdParametersVotes::default(),
            genesis_hash: Some(genesis_hash),
            add_domains_votes: AddDomainsVotes::default(),
            pending_read_rpc_requests: PendingReadRpcRequests::default(),
        })
    }

    // This function can be used to transfer the MPC network to a new contract.
    #[private]
    #[init]
    #[handle_result]
    pub fn init_running(
        domains: Vec<dtos::DomainConfig>,
        next_domain_id: dtos::DomainId,
        keyset: dtos::Keyset,
        parameters: dtos::GovernanceThresholdParameters,
        tee_verifier_account_id: AccountId,
        genesis_hash: GenesisHash,
        init_config: Option<dtos::InitConfig>,
    ) -> Result<Self, Error> {
        let keyset: Keyset = keyset.try_into_contract_type()?;
        let parameters: GovernanceThresholdParameters = parameters.try_into_contract_type()?;
        // Log participant count and hash - full parameters exceed NEAR's 16KB log limit at ~100 participants
        let params_hash = env::sha256_array(borsh::to_vec(&parameters).unwrap());
        log!(
            "init_running: signer={}, domains={:?}, keyset={:?}, num_participants={}, threshold={}, parameters_hash={:?}, tee_verifier_account_id={}, genesis_hash={}, init_config={:?}",
            env::signer_account_id(),
            domains,
            keyset,
            parameters.participants().count(),
            parameters.threshold().value(),
            params_hash,
            tee_verifier_account_id,
            genesis_hash,
            init_config,
        );
        parameters.validate()?;
        let domains = DomainRegistry::from_raw_validated(domains, next_domain_id)?;
        // Keep the GovernanceThreshold at least as large as the largest ReconstructionThreshold.
        domain::validate_domains_against_governance(
            domains.domains(),
            parameters.participants().count(),
            parameters.threshold(),
        )?;

        // Check that the domains match exactly those in the keyset.
        let domain_ids_from_domains = domains.domains().iter().map(|d| d.id).collect::<Vec<_>>();
        let domain_ids_from_keyset = keyset
            .domains
            .iter()
            .map(|k| k.domain_id)
            .collect::<Vec<_>>();
        if domain_ids_from_domains != domain_ids_from_keyset {
            return Err(DomainError::DomainsMismatch.into());
        }

        let config: Config = init_config.map(Into::into).unwrap_or_default();

        Ok(MpcContract {
            config,
            protocol_state: ProtocolContractState::Running(RunningContractState::new(
                domains, keyset, parameters,
            )),
            pending_signature_requests: LookupMap::new(StorageKey::PendingSignatureRequestsV4),
            pending_ckd_requests: LookupMap::new(StorageKey::PendingCKDRequestsV3),
            pending_verify_foreign_tx_requests: LookupMap::new(
                StorageKey::PendingVerifyForeignTxRequestsV3,
            ),
            contract_update_votes: Default::default(),
            tee_state: TeeState::default(),
            // Frozen until every initial participant has an accepted attestation.
            accept_requests: false,
            node_migrations: NodeMigrations::default(),
            foreign_chains: Lazy::new(
                StorageKey::ForeignChainMetadata,
                ForeignChainsMetadata::default(),
            ),
            tee_verifier_account_id,
            tee_verifier_votes: TeeVerifierVotes::default(),
            available_attestation_grants: IterableMap::new(StorageKey::AttestationGrants),
            parameters_votes: GovernanceThresholdParametersVotes::default(),
            genesis_hash: Some(genesis_hash),
            add_domains_votes: AddDomainsVotes::default(),
            pending_read_rpc_requests: PendingReadRpcRequests::default(),
        })
    }

    /// This will be called internally by the contract to migrate the state when a new contract
    /// is deployed. This function should be changed every time state is changed to do the proper
    /// migrate flow.
    ///
    /// If nothing is changed, then this function will just return the current state. If it fails
    /// to read the state, then it will return an error.
    #[private]
    #[init(ignore_state)]
    #[handle_result]
    pub fn migrate() -> Result<Self, Error> {
        log!("migrating contract");

        match try_state_read::<v3_19_0_state::MpcContract>() {
            Ok(Some(state)) => return Ok(state.into()),
            Ok(None) => return Err(InvalidState::ContractStateIsMissing.into()),
            Err(err) => {
                log!("failed to deserialize state into 3.19.0 state: {:?}", err);
            }
        };

        match try_state_read::<Self>() {
            Ok(Some(state)) => Ok(state),
            Ok(None) => Err(InvalidState::ContractStateIsMissing.into()),
            Err(err) => env::panic_str(&format!("could not deserialize contract state: {err}")),
        }
    }

    pub fn state(&self) -> near_mpc_contract_interface::types::ProtocolContractState {
        (&self.protocol_state).into_dto_type()
    }

    pub fn config(&self) -> dtos::Config {
        dtos::Config::from(&self.config)
    }

    pub fn genesis_hash(&self) -> Option<GenesisHash> {
        self.genesis_hash
    }

    // contract version
    pub fn version() -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}

fn try_state_read<T: borsh::BorshDeserialize>() -> Result<Option<T>, std::io::Error> {
    env::storage_read(MpcContract::state_key())
        .map(|data| T::try_from_slice(&data))
        .transpose()
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::primitives::test_utils;
    use crate::primitives::thresholds::GovernanceThreshold;
    use dtos::{DomainConfig, DomainId, DomainPurpose, Protocol, ReconstructionThreshold};
    use rand::{SeedableRng, rngs::StdRng};

    fn parameters(rng: &mut impl rand::Rng) -> GovernanceThresholdParameters {
        GovernanceThresholdParameters::new(
            test_utils::gen_participants(3, rng),
            GovernanceThreshold::new(2),
        )
        .unwrap()
    }

    #[test]
    fn init__should_store_no_attestations_and_not_accept_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let parameters = parameters(&mut rng);

        // When
        let contract = MpcContract::init(
            (&parameters).into_dto_type(),
            test_utils::bogus_tee_verifier_account_id(),
            test_utils::bogus_genesis_hash(),
            None,
        )
        .unwrap();

        // Then
        assert!(contract.tee_state.nodes.is_empty());
        assert!(!contract.accept_requests);
    }

    #[test]
    fn init_running__should_store_no_attestations_and_not_accept_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let parameters = parameters(&mut rng);
        let domain = DomainConfig {
            id: DomainId::default(),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        };

        // When
        let contract = api::test_utils::init_running_with_domain(&parameters, domain);

        // Then
        assert!(contract.tee_state.nodes.is_empty());
        assert!(!contract.accept_requests);
    }

    #[cfg(feature = "read-rpc")]
    #[test]
    fn migrate__should_keep_the_read_rpc_yield_counter() {
        // Given
        let mut contract = MpcContract::new_from_protocol_state(ProtocolContractState::Running(
            crate::state::test_utils::gen_running_state(1, &mut StdRng::seed_from_u64(42)),
        ));
        contract.pending_read_rpc_requests.take_next_yield_id();
        env::state_write(&contract);

        // When
        let mut migrated = MpcContract::migrate().unwrap();

        // Then
        assert_eq!(
            migrated.pending_read_rpc_requests.take_next_yield_id(),
            contract.pending_read_rpc_requests.take_next_yield_id()
        );
    }
}
