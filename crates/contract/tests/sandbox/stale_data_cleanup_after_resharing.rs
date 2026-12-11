#![allow(non_snake_case)]

use crate::sandbox::{
    common::SandboxTestSetup,
    utils::{
        self,
        foreign_chain_utils::{self, PRODUCTION_WHITELISTED_CHAINS},
        interface::IntoContractType,
        resharing_utils,
        sandbox_mpc_contract::SandboxMpcContract,
        transactions,
    },
};
use mpc_contract::primitives::{
    participants::Participants,
    thresholds::{GovernanceThreshold, GovernanceThresholdParameters},
};
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::types::{self as dtos, Protocol};
use near_workspaces::Account;
use rand::{SeedableRng, rngs::StdRng};
use rstest::rstest;
use std::collections::BTreeMap;

const PROSPECTIVE_EPOCH_ID: dtos::EpochId = dtos::EpochId(6);

struct DepartureSetup {
    setup: SandboxTestSetup,
    initial_participants: Participants,
    remaining_participants: Participants,
}

async fn setup_with_one_domain(number_of_participants: usize, leavers: usize) -> DepartureSetup {
    let mut rng = StdRng::seed_from_u64(42);
    let setup = SandboxTestSetup::builder()
        .with_protocols(&[Protocol::CaitSith])
        .with_number_of_participants(number_of_participants)
        .build(&mut rng)
        .await;
    let initial_participants: Participants =
        (&utils::mpc_contract::assert_running_return_participants(&setup.contract)
            .await
            .unwrap())
            .into_contract_type();
    let remaining_participants = initial_participants.subset(0..number_of_participants - leavers);
    DepartureSetup {
        setup,
        initial_participants,
        remaining_participants,
    }
}

/// Reshares to `remaining_participants`, keeping the governance threshold.
async fn reshare_to(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    remaining_participants: &Participants,
) -> anyhow::Result<()> {
    let threshold = utils::mpc_contract::assert_running_return_threshold(contract).await;
    let parameters = GovernanceThresholdParameters::new(
        remaining_participants.clone(),
        GovernanceThreshold::new(threshold.0),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    resharing_utils::do_resharing(
        &accounts[..remaining_participants.len()],
        contract,
        parameters,
        PROSPECTIVE_EPOCH_ID,
    )
    .await
}

#[rstest]
#[case::mainnet_shape(18, 2, &[0, 1], 10)]
#[case::many_removals(20, 4, &[0, 1, 16, 17, 18, 19], 12)]
#[tokio::test]
async fn vote_reshared__should_remove_foreign_chains_configs_of_departed_participants(
    #[case] number_of_participants: usize,
    #[case] leavers: usize,
    #[case] pending_voter_indices: &[usize],
    #[case] pending_vote_chain_count: usize,
) {
    // Given
    let DepartureSetup {
        setup,
        initial_participants,
        remaining_participants,
    } = setup_with_one_domain(number_of_participants, leavers).await;
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts: accounts,
        ..
    } = &setup;
    let whitelist = PRODUCTION_WHITELISTED_CHAINS
        .into_iter()
        .map(|chain| (chain, foreign_chain_utils::chain_entry(4, 3)))
        .collect();
    foreign_chain_utils::vote_in_whitelist(contract, accounts, whitelist).await;
    foreign_chain_utils::register_foreign_chains_configs(
        contract,
        accounts,
        &PRODUCTION_WHITELISTED_CHAINS,
    )
    .await;
    let pending_votes: NonEmptyBTreeMap<_, _> = PRODUCTION_WHITELISTED_CHAINS
        [..pending_vote_chain_count]
        .iter()
        .map(|chain| (*chain, foreign_chain_utils::chain_entry(5, 3)))
        .collect::<BTreeMap<_, _>>()
        .try_into()
        .unwrap();
    let pending_voters: Vec<Account> = pending_voter_indices
        .iter()
        .map(|index| accounts[*index].clone())
        .collect();
    transactions::execute_async_handle_calls(&pending_voters, contract, |handle| {
        let pending_votes = pending_votes.clone();
        async move {
            handle
                .vote_update_foreign_chain_providers(pending_votes)
                .await
        }
    })
    .await
    .unwrap();
    assert_eq!(
        contract.get_foreign_chains_configs().await.unwrap().value,
        foreign_chain_utils::foreign_chains_configs_of(
            &initial_participants,
            &PRODUCTION_WHITELISTED_CHAINS
        ),
    );

    // When
    let resharing = reshare_to(contract, accounts, &remaining_participants).await;

    // Then
    resharing.expect("every receipt of the resharing should succeed");
    assert_eq!(
        contract.get_foreign_chains_configs().await.unwrap().value,
        foreign_chain_utils::foreign_chains_configs_of(
            &remaining_participants,
            &PRODUCTION_WHITELISTED_CHAINS
        ),
    );
}

#[tokio::test]
async fn vote_reshared__should_remove_node_migration_data_of_departed_participants() {
    // Given
    let DepartureSetup {
        setup,
        remaining_participants,
        ..
    } = setup_with_one_domain(18, 2).await;
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts: accounts,
        ..
    } = &setup;
    let backup_service_info = dtos::BackupServiceInfo {
        public_key: dtos::Ed25519PublicKey([1; 32]),
    };
    transactions::execute_async_handle_calls(accounts, contract, |handle| {
        let backup_service_info = backup_service_info.clone();
        async move { handle.register_backup_service(backup_service_info).await }
    })
    .await
    .unwrap();

    // When
    let resharing = reshare_to(contract, accounts, &remaining_participants).await;

    // Then
    resharing.expect("every receipt of the resharing should succeed");
    let expected: dtos::MigrationInfo = remaining_participants
        .participants()
        .iter()
        .map(|(account_id, _, _)| {
            (
                account_id.clone(),
                (Some(backup_service_info.clone()), None),
            )
        })
        .collect::<BTreeMap<_, _>>()
        .into();
    assert_eq!(contract.migration_info().await.unwrap().value, expected);
}
