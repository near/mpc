use crate::MpcContract;
use crate::api::test_utils;
use crate::dto_mapping::IntoInterfaceType;
use crate::primitives;
use crate::primitives::key_state::{AttemptId, EpochId, KeyForDomain, Keyset};
use crate::primitives::thresholds::{GovernanceThreshold, GovernanceThresholdParameters};
use crate::tee::test_utils::Environment;
use k256::ecdsa::SigningKey;
use near_account_id::AccountId;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::events::ReadRpcYieldCreated;
use near_mpc_contract_interface::types as dtos;
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;
use rand::SeedableRng;
use std::collections::{BTreeMap, BTreeSet};

/// Votes `chain` into the on-chain RPC whitelist with the signing threshold of participants.
pub(super) fn whitelist_chain(contract: &mut MpcContract, chain: dtos::ForeignChain) {
    let batch = NonEmptyBTreeMap::new(chain, ::test_utils::contract_types::dummy_chain_entry());
    let threshold = contract.threshold().unwrap().value() as usize;
    let participants = test_utils::participant_account_ids(contract);
    assert!(
        participants.len() >= threshold,
        "need at least {threshold} participants to whitelist a chain, got {}",
        participants.len()
    );
    for account_id in participants.iter().take(threshold) {
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(account_id.clone())
                .predecessor_account_id(account_id.clone())
                .build()
        );
        contract
            .vote_update_foreign_chain_providers(batch.clone())
            .expect("vote should succeed");
    }
}

pub(super) fn register_foreign_chains_config_for(
    contract: &mut MpcContract,
    account_id: &AccountId,
    chains: impl IntoIterator<Item = dtos::ForeignChain>,
    rng: &mut impl rand::Rng,
) {
    let foreign_chains_config: dtos::ForeignChainsConfig =
        chains.into_iter().collect::<BTreeSet<_>>().into();
    let tls_key = contract
        .protocol_state
        .threshold_parameters()
        .unwrap()
        .participants()
        .info(account_id)
        .expect("account must be a participant")
        .tls_public_key
        .clone();
    let mut env = Environment::new(None, Some(account_id.clone()), None, rng);
    env.set_pk(test_utils::must_get_attested_signer_key(contract, &tls_key));
    contract
        .register_foreign_chains_config(foreign_chains_config)
        .expect("register should succeed");
}

/// Whitelists the chains and registers them for all participants, making them available.
pub(crate) fn make_chains_available(
    contract: &mut MpcContract,
    chains: impl IntoIterator<Item = dtos::ForeignChain>,
    rng: &mut impl rand::Rng,
) {
    let chains: Vec<_> = chains.into_iter().collect();
    for chain in &chains {
        whitelist_chain(contract, *chain);
    }
    for account_id in test_utils::participant_account_ids(contract) {
        register_foreign_chains_config_for(contract, &account_id, chains.iter().copied(), rng);
    }
}

pub(crate) fn sign_payload_hash(
    secret_key: &k256::Scalar,
    payload_hash: &dtos::Hash256,
) -> dtos::SignatureResponse {
    let signing_key = SigningKey::from_bytes(&secret_key.to_bytes()).unwrap();
    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&payload_hash.0)
        .unwrap();
    dtos::SignatureResponse::Secp256k1(dtos::K256Signature::from_ecdsa_recoverable(
        &signature,
        recovery_id,
    ))
}

pub(crate) fn ethereum_request(domain_public_key: dtos::PublicKey) -> dtos::ReadRpcRequestArgs {
    dtos::ReadRpcRequestArgs {
        request: dtos::ForeignChainRpcRequest::Ethereum(dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([7u8; 32]),
            extractors: [dtos::EvmExtractor::BlockHash].into(),
            finality: dtos::EvmFinality::Finalized,
        }),
        domain_public_key,
        expected_values: vec![dtos::ExtractedValue::EvmExtractedValue(
            dtos::EvmExtractedValue::BlockHash(dtos::Hash256([42u8; 32])),
        )],
    }
}

pub(crate) fn announced_yield_ids() -> Vec<dtos::YieldId> {
    near_sdk::test_utils::get_logs()
        .iter()
        .filter_map(|line| ReadRpcYieldCreated::from_log_line(line))
        .map(|event| event.yield_id)
        .collect()
}

pub(crate) struct TwoDomainSetup {
    pub(crate) contract: MpcContract,
    pub(crate) secret_keys: BTreeMap<dtos::DomainId, k256::Scalar>,
}

/// A running contract with the foreign transaction domains 0 and 1, each under its own key, and
/// Ethereum available. Calls come from an attested participant.
pub(crate) fn setup_with_two_foreign_tx_domains() -> TwoDomainSetup {
    let mut rng = rand::rngs::StdRng::from_seed([42u8; 32]);
    let domain_ids = [dtos::DomainId(0), dtos::DomainId(1)];
    let keys = domain_ids.map(|domain_id| (domain_id, test_utils::new_secp256k1(&mut rng)));
    let keyset = Keyset::new(
        EpochId::new(0),
        keys.iter()
            .map(|(domain_id, (public_key, _))| KeyForDomain {
                domain_id: *domain_id,
                key: dtos::PublicKey::from(public_key.clone())
                    .try_into()
                    .unwrap(),
                attempt: AttemptId::new(),
            })
            .collect(),
    );
    let parameters = GovernanceThresholdParameters::new(
        primitives::test_utils::gen_participants(4, &mut rng),
        GovernanceThreshold::new(3),
    )
    .unwrap();
    let mut contract = MpcContract::init_running(
        domain_ids
            .map(|id| dtos::DomainConfig {
                id,
                protocol: dtos::Protocol::CaitSith,
                reconstruction_threshold: dtos::ReconstructionThreshold::new(3),
                purpose: dtos::DomainPurpose::ForeignTx,
            })
            .to_vec(),
        dtos::DomainId(2),
        (&keyset).into_dto_type(),
        (&parameters).into_dto_type(),
        primitives::test_utils::bogus_tee_verifier_account_id(),
        primitives::test_utils::bogus_genesis_hash(),
        None,
    )
    .unwrap();
    test_utils::prepay_and_attest_all_participants(&mut contract, &mut rng);
    make_chains_available(&mut contract, [dtos::ForeignChain::Ethereum], &mut rng);
    test_utils::with_active_participant_and_attested_context(&contract);
    TwoDomainSetup {
        contract,
        secret_keys: keys
            .into_iter()
            .map(|(domain_id, (_, secret_key))| (domain_id, secret_key))
            .collect(),
    }
}
