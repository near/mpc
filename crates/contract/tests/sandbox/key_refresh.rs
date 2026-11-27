use crate::sandbox::{
    common::SandboxTestSetup,
    utils::{
        consts::ALL_PROTOCOLS, mpc_contract, resharing_utils,
        sandbox_mpc_contract::SandboxMpcContract, transactions::CallMpcContract,
    },
};
use near_mpc_contract_interface::types::{
    EpochId, InitConfig, ProtocolContractState, RunningContractState,
};
use rand::{SeedableRng, rngs::StdRng};
use std::assert_matches;

#[tokio::test]
#[expect(non_snake_case)]
async fn trigger_key_refresh__should_start_resharing_onto_the_same_participants_when_due() {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = setup_with_refresh_due(&mut rng).await;
    let initial_state = running_state(&contract).await;

    // When
    let execution = mpc_signer_accounts[0]
        .call_mpc(contract.id())
        .trigger_key_refresh()
        .await
        .unwrap();

    // Then
    let ProtocolContractState::Resharing(resharing_state) =
        mpc_contract::get_state(&contract).await
    else {
        panic!("expected resharing state: {execution:#?}");
    };
    assert_eq!(
        resharing_state.resharing_key.parameters,
        initial_state.parameters
    );
    assert_eq!(
        resharing_state.resharing_key.epoch_id,
        EpochId(initial_state.keyset.epoch_id.0 + 1)
    );
}

#[tokio::test]
#[expect(non_snake_case)]
async fn vote_reshared__should_complete_a_key_refresh_with_unchanged_keys_and_participants() {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = setup_with_refresh_due(&mut rng).await;
    let initial_state = running_state(&contract).await;
    let prospective_epoch_id = EpochId(initial_state.keyset.epoch_id.0 + 1);
    mpc_signer_accounts[0]
        .call_mpc(contract.id())
        .trigger_key_refresh()
        .await
        .unwrap()
        .into_result()
        .unwrap();

    // When
    let result =
        resharing_utils::conclude_resharing(&contract, &mpc_signer_accounts, prospective_epoch_id)
            .await;

    // Then
    assert_matches!(result, Ok(()));
    let refreshed_state = running_state(&contract).await;
    assert_eq!(refreshed_state.keyset.epoch_id, prospective_epoch_id);
    assert_eq!(refreshed_state.parameters, initial_state.parameters);
    assert_eq!(refreshed_state.domains, initial_state.domains);
    assert_eq!(public_keys(&refreshed_state), public_keys(&initial_state));
}

#[tokio::test]
#[expect(non_snake_case)]
async fn trigger_key_refresh__should_fail_before_refresh_is_due() {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    // When
    let execution = mpc_signer_accounts[0]
        .call_mpc(contract.id())
        .trigger_key_refresh()
        .await
        .unwrap();

    // Then
    let failure = format!("{:?}", execution.into_result().unwrap_err());
    assert!(failure.contains("Key refresh is not due"), "{failure}");
    assert_matches!(
        mpc_contract::get_state(&contract).await,
        ProtocolContractState::Running(_)
    );
}

async fn setup_with_refresh_due(rng: &mut StdRng) -> SandboxTestSetup {
    SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .with_init_config(InitConfig {
            // Sandbox block time cannot be advanced.
            key_refresh_period_seconds: Some(0),
            ..InitConfig::default()
        })
        .build(rng)
        .await
}

async fn running_state(contract: &SandboxMpcContract) -> RunningContractState {
    let ProtocolContractState::Running(state) = mpc_contract::get_state(contract).await else {
        panic!("expected running state");
    };
    state
}

fn public_keys(state: &RunningContractState) -> Vec<String> {
    state
        .keyset
        .domains
        .iter()
        .map(|key| format!("{:?}", key.key))
        .collect()
}
