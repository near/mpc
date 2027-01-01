#![allow(non_snake_case)]

use crate::sandbox::{
    common::{self, SandboxTestSetup},
    utils::{mpc_contract, sign_utils::DomainResponseTest, transactions::CallMpcContract},
};
use anyhow::Result;
use near_mpc_contract_interface::types::{Attestation, Config, MockAttestation, Protocol, Update};
use rand::{SeedableRng, rngs::StdRng};

#[tokio::test]
async fn enforcement__should_lift_a_pause_and_refuse_only_the_unattested_node() -> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        keys,
    } = SandboxTestSetup::builder()
        .with_protocols(&[Protocol::CaitSith])
        .with_number_of_participants(3)
        .build(&mut rng)
        .await;
    let [attested_node, .., unattested_node] = mpc_signer_accounts.as_slice() else {
        anyhow::bail!("the setup should have several participants");
    };
    mpc_contract::let_attestation_expire(unattested_node, &contract, &worker).await?;
    attested_node
        .call_mpc(contract.id())
        .verify_tee()
        .await?
        .into_result()?;
    let mut new_request = || DomainResponseTest::new(&mut rng, &keys[0], attested_node.id());
    let (first_request, second_request) = (new_request(), new_request());

    // When
    let enforcing_config = Config {
        enforce_attested_connections: true,
        ..mpc_contract::get_config(&contract).await?
    };
    let update = Update::Config(enforcing_config);
    common::approve_contract_update(
        &contract,
        &mpc_signer_accounts,
        near_mpc_sdk::update::hash(&update),
    )
    .await;
    attested_node
        .call_mpc(contract.id())
        .submit_contract_update(update)
        .await?
        .into_result()?;

    let first_status = first_request
        .submit_request_ensure_included(attested_node, &contract)
        .await?;
    let refused = first_request
        .submit_response(&contract, unattested_node)
        .await;
    first_request
        .submit_response(&contract, attested_node)
        .await?;

    mpc_contract::submit_participant_info(
        unattested_node,
        &contract,
        &Attestation::Mock(MockAttestation::Valid),
        &mpc_contract::participant_tls_key(unattested_node, &contract).await?,
    )
    .await?
    .into_result()?;
    let second_status = second_request
        .submit_request_ensure_included(attested_node, &contract)
        .await?;
    second_request
        .submit_response(&contract, unattested_node)
        .await?;

    // Then
    let refusal = format!("{:?}", refused.unwrap_err());
    assert!(
        refusal.contains("Caller must be an attested participant"),
        "{refusal}"
    );
    first_request.verify_execution_outcome(first_status).await?;
    second_request.verify_execution_outcome(second_status).await
}
