use chain_gateway::errors::NearViewClientError;
use chain_gateway::transaction_sender::SubmitFunctionCall;
use chain_gateway_test_contract::{
    args,
    consts::{DEFAULT_VALUE, VIEW_VALUE},
};
use near_contract_transport::{
    Json, ObservedState, TransportError, ViewArgs, ViewContract, WatchContractState,
};
use std::assert_matches;
use std::time::{Duration, UNIX_EPOCH};

use crate::common::localnet::{Localnet, LocalnetBuilder};

/// Checks if viewing a valid contract method succeeds
#[tokio::test]
async fn test_view_method_contract_state() {
    let localnet = Localnet::new().await;
    let contract_id = localnet.contract.account_id.clone();
    let observer_gw = &localnet.observer.chain_gateway;

    let value: ObservedState<String> = observer_gw
        .view::<_, Json>(contract_id, ViewArgs::no_args(VIEW_VALUE))
        .await
        .expect("view call should succeed");

    assert_eq!(value.value, DEFAULT_VALUE);
    localnet.shutdown().await;
}

/// Checks if viewing an invalid contract method fails
#[tokio::test]
async fn test_view_method_nonexistent_method_returns_error() {
    let localnet = Localnet::new().await;
    let contract_id = localnet.contract.account_id.clone();
    let observer_gw = &localnet.observer.chain_gateway;

    let result = observer_gw
        .view::<String, Json>(contract_id, ViewArgs::no_args("nonexistent"))
        .await;

    let err = result.expect_err("calling a nonexistent method should fail");
    assert_matches!(
        err,
        TransportError::View(NearViewClientError::ResponseError { .. })
    );
    localnet.shutdown().await;
}

/// Checks if subscribing to the state succeeds
#[tokio::test]
async fn test_subscription_receives_initial_value() {
    let localnet = Localnet::new().await;
    let contract_id = localnet.contract.account_id.clone();
    let observer_gw = &localnet.observer.chain_gateway;

    {
        let mut sub = observer_gw
            .view::<String, Json>(contract_id, ViewArgs::no_args(VIEW_VALUE))
            .subscribe()
            .await;

        let res = sub.latest().expect("subscription latest should succeed");
        assert_eq!(res.value, DEFAULT_VALUE);
    }
    localnet.shutdown().await;
}

#[tokio::test]
#[expect(non_snake_case)]
async fn view_at_latest_final_block__should_keep_answering_from_that_block() {
    // Given
    let mut localnet = LocalnetBuilder::new()
        .with_test_account("dummy_user.near".parse().unwrap())
        .build()
        .await;
    let signer = localnet.take_test_account().signer;
    let contract_id = localnet.contract.account_id.clone();
    let gateway = &localnet.observer.chain_gateway;
    let before = UNIX_EPOCH.elapsed().unwrap();
    let view = gateway.view_at_latest_final_block().await.unwrap();
    let after = UNIX_EPOCH.elapsed().unwrap();
    let new_value = "set after the block";
    gateway
        .submit_function_call_tx(
            &signer,
            contract_id.clone(),
            args::make_set_value_args(new_value),
        )
        .await
        .unwrap();
    let latest = gateway
        .view::<String, Json>(contract_id.clone(), ViewArgs::no_args(VIEW_VALUE))
        .subscribe()
        .await
        .wait_for(Duration::from_secs(30), |value| value == new_value)
        .await
        .unwrap();

    // When
    let observed = view
        .view::<String, Json>(contract_id, ViewArgs::no_args(VIEW_VALUE))
        .await
        .unwrap();

    // Then
    assert_eq!(observed.value, DEFAULT_VALUE);
    assert!(observed.observed_at < latest.observed_at);
    assert!((before - Duration::from_mins(1)..=after).contains(&view.block_time()));
    localnet.shutdown().await;
}
