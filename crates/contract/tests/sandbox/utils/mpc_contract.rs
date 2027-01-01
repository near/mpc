use std::collections::BTreeSet;

use crate::sandbox::utils::sandbox_mpc_contract::SandboxMpcContract;
use crate::sandbox::utils::transactions::CallMpcContract;

use super::transactions;
use anyhow::Context as _;
use mpc_primitives::hash::{LauncherImageHash, NodeImageHash, TeeVerifierCodeHash};
use near_mpc_contract_interface::types::{
    Attestation, Config, Ed25519PublicKey, GovernanceThreshold, NodeInfo, Participants,
    ProtocolContractState, StoredAttestation,
};
use near_workspaces::{
    Account, AccountId, Worker, network::Sandbox, result::ExecutionFinalResult, types::NearToken,
};
use test_utils::attestation;

pub fn total_gas_fee(result: &ExecutionFinalResult) -> NearToken {
    result
        .outcomes()
        .iter()
        .map(|outcome| outcome.tokens_burnt)
        .fold(NearToken::ZERO, NearToken::saturating_add)
}

pub async fn get_config(contract: &SandboxMpcContract) -> anyhow::Result<Config> {
    Ok(contract.config().await?.value)
}

pub async fn get_state(contract: &SandboxMpcContract) -> ProtocolContractState {
    contract.state().await.unwrap().value
}

pub async fn get_participants(contract: &SandboxMpcContract) -> anyhow::Result<Participants> {
    let state = get_state(contract).await;
    let ProtocolContractState::Running(running) = state else {
        panic!("Expected running state")
    };

    Ok(running.parameters.participants)
}

pub async fn get_tee_accounts(contract: &SandboxMpcContract) -> anyhow::Result<BTreeSet<NodeInfo>> {
    Ok(contract
        .get_tee_accounts()
        .await?
        .value
        .into_iter()
        .collect())
}

pub async fn available_attestation_grants(
    contract: &SandboxMpcContract,
    account_id: &AccountId,
) -> anyhow::Result<u32> {
    Ok(contract
        .available_attestation_grants(account_id.clone())
        .await?
        .value)
}

pub async fn prepay_attestation_grants(
    payer: &Account,
    contract: &SandboxMpcContract,
    beneficiary: &AccountId,
    grants: u32,
) -> anyhow::Result<ExecutionFinalResult> {
    let fee = contract.attestation_storage_fee().await?;
    let total = NearToken::from_yoctonear(fee.as_yoctonear() * u128::from(grants));
    payer
        .call_mpc(contract.id())
        .prepay_attestation_storage(beneficiary.clone(), grants, total)
        .await
        .map_err(Into::into)
}

/// Prepays one grant, then submits. For a first submission; a re-attestation of a key the
/// account already owns consumes no grant and should use [`submit_participant_info`].
pub async fn prepay_and_submit_participant_info(
    account: &Account,
    contract: &SandboxMpcContract,
    attestation: &Attestation,
    tls_key: &Ed25519PublicKey,
) -> anyhow::Result<ExecutionFinalResult> {
    let prepayment = prepay_attestation_grants(account, contract, account.id(), 1).await?;
    anyhow::ensure!(prepayment.is_success(), "prepayment failed: {prepayment:?}");
    submit_participant_info(account, contract, attestation, tls_key).await
}

/// Submits without prepaying anything.
pub async fn submit_participant_info(
    account: &Account,
    contract: &SandboxMpcContract,
    attestation: &Attestation,
    tls_key: &Ed25519PublicKey,
) -> anyhow::Result<ExecutionFinalResult> {
    // TODO(#3906): check if inlining is nicer once we ported the entire contract interface.
    let contract_handle = account.call_mpc(contract.id());
    contract_handle
        .submit_participant_info(attestation.clone(), tls_key.clone())
        .await
        .map_err(Into::into)
}

/// Replaces the attestation of a participant with one that has expired on return.
pub async fn let_attestation_expire(
    participant: &Account,
    contract: &SandboxMpcContract,
    worker: &Worker<Sandbox>,
) -> anyhow::Result<()> {
    const ATTESTATION_EXPIRY_SECONDS: u64 = 5;
    // 100 blocks reliably advances the block timestamp past the 5-second expiry window.
    const BLOCKS_TO_FAST_FORWARD: u64 = 100;

    let block_time = async || {
        let block = worker.view_block().await?;
        anyhow::Ok(block.timestamp() / 1_000_000_000)
    };
    let expiry = block_time().await? + ATTESTATION_EXPIRY_SECONDS;
    submit_participant_info(
        participant,
        contract,
        &Attestation::Mock(attestation::mock_expiring_at(expiry)),
        &participant_tls_key(participant, contract).await?,
    )
    .await?
    .into_result()?;
    worker.fast_forward(BLOCKS_TO_FAST_FORWARD).await?;
    anyhow::ensure!(
        block_time().await? > expiry,
        "fast-forwarding should go past the expiry"
    );
    Ok(())
}

pub async fn participant_tls_key(
    participant: &Account,
    contract: &SandboxMpcContract,
) -> anyhow::Result<Ed25519PublicKey> {
    get_participants(contract)
        .await?
        .participants
        .into_iter()
        .find(|(account_id, _, _)| account_id == participant.id())
        .map(|(_, _, info)| info.tls_public_key)
        .context("the account should be a participant")
}

pub async fn tee_verifier_account_id(contract: &SandboxMpcContract) -> AccountId {
    contract.tee_verifier_account_id().await.unwrap().value
}

pub async fn get_participant_attestation(
    contract: &SandboxMpcContract,
    tls_key: &Ed25519PublicKey,
) -> anyhow::Result<Option<StoredAttestation>> {
    Ok(contract.get_attestation(tls_key).await?.value)
}

pub async fn assert_running_return_participants(
    contract: &SandboxMpcContract,
) -> anyhow::Result<Participants> {
    // Verify contract is back to running state with new threshold
    let final_state: ProtocolContractState = contract.state().await?.value;
    let ProtocolContractState::Running(running_state) = final_state else {
        panic!(
            "Expected contract to be in Running state after resharing, but got: {:?}",
            final_state
        );
    };
    Ok(running_state.parameters.participants)
}

pub async fn assert_running_return_threshold(contract: &SandboxMpcContract) -> GovernanceThreshold {
    let final_state: ProtocolContractState = get_state(contract).await;
    let ProtocolContractState::Running(running_state) = final_state else {
        panic!(
            "Expected contract to be in Running state: {:?}",
            final_state
        );
    };
    running_state.parameters.threshold
}

pub async fn vote_for_hash(
    account: &Account,
    contract: &SandboxMpcContract,
    image_hash: &NodeImageHash,
) -> anyhow::Result<()> {
    let result = account
        .call_mpc(contract.id())
        .vote_mpc_node_manifest_digest(*image_hash)
        .await?;
    transactions::all_receipts_successful(result)?;
    Ok(())
}

pub async fn vote_add_launcher_hash(
    account: &Account,
    contract: &SandboxMpcContract,
    launcher_hash: &LauncherImageHash,
) -> anyhow::Result<()> {
    let result = account
        .call_mpc(contract.id())
        .vote_add_launcher_hash(*launcher_hash)
        .await?;
    transactions::all_receipts_successful(result)?;
    Ok(())
}

pub async fn vote_tee_verifier_change(
    accounts: &[Account],
    contract: &SandboxMpcContract,
    verifier: &AccountId,
) -> anyhow::Result<()> {
    // Arbitrary: the hash only buckets votes (voters must commit to the same
    // value), the contract never compares it to the deployed verifier code.
    let expected_code_hash = TeeVerifierCodeHash::new([7u8; 32]);
    transactions::execute_async_handle_calls(accounts, contract, |handle| {
        let verifier = verifier.clone();
        async move {
            handle
                .vote_tee_verifier_change(verifier, expected_code_hash)
                .await
        }
    })
    .await
}
