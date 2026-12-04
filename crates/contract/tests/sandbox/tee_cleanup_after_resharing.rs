#![allow(non_snake_case)]

use crate::sandbox::utils;
use crate::sandbox::{
    common::{self, SandboxTestSetup},
    utils::{interface::IntoContractType, resharing_utils},
};
use anyhow::Result;
use mpc_contract::primitives::{
    self,
    participants::Participants,
    thresholds::{GovernanceThreshold, GovernanceThresholdParameters},
};
use near_mpc_contract_interface::types::{self as dtos, Attestation, MockAttestation, Protocol};
use rand::{SeedableRng, rngs::StdRng};
use test_utils::attestation;

/// Integration test that validates the end-to-end behavior of the TEE attestation store
/// through a full resharing cycle.
///
/// This test:
/// 1. Sets up an initial participant set with TEE attestations
/// 2. Adds additional TEE attestations that do not belong to any participant
/// 3. Initiates a new resharing with a subset of the original participants
/// 4. Completes the resharing process by voting
/// 5. Verifies that after `vote_reshared` the contract returns to [`Running`] with the reduced set
/// 6. Confirms valid non-participant attestations remain in TEE storage: the post-resharing
///    `clean_invalid_attestations` sweep only evicts entries failing re-verification
///    (expired, stale docker/launcher/measurement whitelists), and mock [`Valid`]
///    attestations never fail re-verification.
#[tokio::test]
async fn reshare__should_leave_valid_non_participant_attestations_in_storage() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(&[Protocol::CaitSith])
        .build(&mut rng)
        .await;

    // extract initial participants:
    let initial_participants =
        utils::mpc_contract::assert_running_return_participants(&contract).await?;
    let threshold = utils::mpc_contract::assert_running_return_threshold(&contract).await;
    let internal_initial_participants: Participants = (&initial_participants).into_contract_type();
    let mut expected_nodes =
        common::build_sandbox_nodes(&internal_initial_participants, &mpc_signer_accounts);

    // Verify TEE info for initial participants was added
    let nodes_with_tees = utils::mpc_contract::get_tee_accounts(&contract)
        .await
        .unwrap();
    assert_eq!(nodes_with_tees, expected_nodes);

    let (mut env_non_participant_accounts, non_participants) =
        common::gen_accounts(&worker, 1, &mut rng).await;
    let non_participant_nodes =
        common::build_sandbox_nodes(&non_participants, &env_non_participant_accounts);
    common::prepay_and_submit_tee_attestations(
        &contract,
        &mut env_non_participant_accounts,
        &non_participant_nodes,
    )
    .await?;
    expected_nodes.extend(non_participant_nodes);

    let new_node = common::sandbox_node(
        &mpc_signer_accounts[0],
        primitives::test_utils::bogus_ed25519_public_key(&mut rng),
    );
    let attestation = Attestation::Mock(MockAttestation::Valid); // TODO(#1109): add TLS key
    let result = utils::mpc_contract::prepay_and_submit_participant_info(
        &mpc_signer_accounts[0],
        &contract,
        &attestation,
        &new_node.tls_public_key,
    )
    .await?;
    assert!(result.is_success());

    expected_nodes.insert(new_node);

    // Verify TEE info for prospective participants was added and TEE info for initial participants persists
    let initial_and_non_participants = utils::mpc_contract::get_tee_accounts(&contract)
        .await
        .unwrap();
    assert_eq!(initial_and_non_participants, expected_nodes);

    // Now, we do a resharing. We only retain `threshold` of the initial participants
    let new_participants = internal_initial_participants.subset(0..threshold.0 as usize);

    let new_threshold_parameters = GovernanceThresholdParameters::new(
        new_participants.clone(),
        GovernanceThreshold::new(threshold.0),
    )
    .unwrap();

    let prospective_epoch_id = dtos::EpochId(6);

    resharing_utils::do_resharing(
        &mpc_signer_accounts[..threshold.0 as usize],
        &contract,
        new_threshold_parameters,
        prospective_epoch_id,
    )
    .await?;

    let final_participants: Participants =
        (&utils::mpc_contract::assert_running_return_participants(&contract).await?)
            .into_contract_type();
    assert_eq!(final_participants, new_participants);

    // Verify TEE storage: valid attestations previously stored are still present — the
    // post-reshare `clean_invalid_attestations` sweep only evicts invalid / expired entries.
    let tee_participants_after_reshare = utils::mpc_contract::get_tee_accounts(&contract)
        .await
        .unwrap();
    assert_eq!(tee_participants_after_reshare, expected_nodes);

    Ok(())
}

/// Companion to the test above: verifies that the post-resharing promise chain actually
/// invokes `clean_invalid_attestations` and evicts entries that fail re-verification.
/// [`verify()`] rejects attestations that are already expired at insert time, so this test
/// submits an attestation with an expiry a few seconds in the future and then fast-forwards
/// past it before triggering the reshare.
#[tokio::test]
async fn reshare__should_evict_expired_attestations_via_post_reshare_sweep() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    const ATTESTATION_EXPIRY_SECONDS: u64 = 5;
    const BLOCKS_TO_FAST_FORWARD: u64 = 100;

    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(&[Protocol::CaitSith])
        .build(&mut rng)
        .await;

    let initial_participants: Participants =
        (&utils::mpc_contract::assert_running_return_participants(&contract).await?)
            .into_contract_type();
    let threshold = utils::mpc_contract::assert_running_return_threshold(&contract).await;
    let initial_participants_count = initial_participants.len();

    // Insert an attestation from an outsider whose expiry is a few seconds away.
    let (stale_accounts, _) = common::gen_accounts(&worker, 1, &mut rng).await;
    let stale_account = &stale_accounts[0];
    let stale_tls_key: dtos::Ed25519PublicKey = attestation::p2p_tls_key().into();
    let block_info = worker.view_block().await?;
    let expiry_timestamp_seconds =
        block_info.timestamp() / 1_000_000_000 + ATTESTATION_EXPIRY_SECONDS;
    let expiring_attestation =
        Attestation::Mock(attestation::mock_expiring_at(expiry_timestamp_seconds));
    let submit_result = utils::mpc_contract::prepay_and_submit_participant_info(
        stale_account,
        &contract,
        &expiring_attestation,
        &stale_tls_key,
    )
    .await?;
    assert!(submit_result.is_success());
    assert_eq!(
        utils::mpc_contract::get_tee_accounts(&contract)
            .await
            .unwrap()
            .len(),
        initial_participants_count + 1
    );

    // Advance past the expiry before triggering the reshare so that the post-reshare
    // sweep sees the outsider entry as invalid.
    worker.fast_forward(BLOCKS_TO_FAST_FORWARD).await?;

    // Reshare to the threshold subset; this triggers the post-reshare cleanup promise.
    let new_participants = initial_participants.subset(0..threshold.0 as usize);
    let new_threshold_parameters =
        GovernanceThresholdParameters::new(new_participants, GovernanceThreshold::new(threshold.0))
            .unwrap();
    resharing_utils::do_resharing(
        &mpc_signer_accounts[..threshold.0 as usize],
        &contract,
        new_threshold_parameters,
        dtos::EpochId(6),
    )
    .await?;

    // The expired outsider attestation is evicted by the `clean_invalid_attestations`
    // promise spawned from `vote_reshared`.
    let tee_accounts_after_reshare = utils::mpc_contract::get_tee_accounts(&contract)
        .await
        .unwrap();
    assert!(
        !tee_accounts_after_reshare
            .iter()
            .any(|node| node.account_id == *stale_account.id()),
        "expired outsider attestation should have been evicted by the post-reshare sweep",
    );

    Ok(())
}
