use crate::sandbox::utils::{self, sandbox_mpc_contract::SandboxMpcContract, transactions};
use mpc_contract::primitives::participants::Participants;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::types::{
    self as dtos, AuthScheme, ChainEntry, ChainRouting, ForeignChain, ProviderConfig, ProviderId,
};
use near_workspaces::Account;
use std::collections::{BTreeMap, BTreeSet};

/// Chains whitelisted on mainnet on 2026-10-28, without the Bitcoin entry that 3.18.0 drops.
pub const PRODUCTION_WHITELISTED_CHAINS: [ForeignChain; 12] = [
    ForeignChain::Abstract,
    ForeignChain::Aptos,
    ForeignChain::Arbitrum,
    ForeignChain::Avalanche,
    ForeignChain::Base,
    ForeignChain::Bnb,
    ForeignChain::Fogo,
    ForeignChain::HyperEvm,
    ForeignChain::Polygon,
    ForeignChain::Solana,
    ForeignChain::Starknet,
    ForeignChain::Sui,
];

pub fn chain_entry(provider_count: usize, quorum: u64) -> ChainEntry {
    let providers: BTreeMap<_, _> = (0..provider_count)
        .map(|i| {
            (
                ProviderId(format!("provider{i}")),
                ProviderConfig {
                    base_url: format!("https://provider{i}.example.com/v2/"),
                    auth_scheme: AuthScheme::None,
                    chain_routing: ChainRouting::Embedded,
                },
            )
        })
        .collect();
    ChainEntry {
        providers: providers.try_into().unwrap(),
        quorum,
    }
}

pub async fn vote_in_whitelist(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    whitelist: BTreeMap<ForeignChain, ChainEntry>,
) {
    let threshold = utils::mpc_contract::assert_running_return_threshold(contract).await;
    let threshold = usize::try_from(threshold.0).expect("threshold should fit in usize");
    // One chain per vote: the vote that applies a batch outgrows its gas as the batch grows.
    for (chain, entry) in &whitelist {
        let batch = NonEmptyBTreeMap::new(*chain, entry.clone());
        transactions::execute_async_handle_calls(&accounts[..threshold], contract, |handle| {
            let batch = batch.clone();
            async move { handle.vote_update_foreign_chain_providers(batch).await }
        })
        .await
        .expect("whitelist vote should succeed");
    }
    assert_eq!(
        contract
            .allowed_foreign_chain_providers()
            .await
            .unwrap()
            .value,
        whitelist,
        "whitelist should be voted in"
    );
}

/// Registers `chains` as the foreign-chain config of every account's node.
pub async fn register_foreign_chains_configs(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    chains: &[ForeignChain],
) {
    let foreign_chains_config = foreign_chains_config(chains);
    transactions::execute_async_handle_calls(accounts, contract, |handle| {
        let foreign_chains_config = foreign_chains_config.clone();
        async move {
            handle
                .register_foreign_chains_config(foreign_chains_config)
                .await
        }
    })
    .await
    .expect("foreign chains config registration should succeed");
}

/// The configs that [`register_foreign_chains_configs`] stores for `participants`.
pub fn foreign_chains_configs_of(
    participants: &Participants,
    chains: &[ForeignChain],
) -> dtos::ForeignChainsConfigs {
    let foreign_chains_config = foreign_chains_config(chains);
    participants
        .participants()
        .iter()
        .map(|(_, _, info)| (info.tls_public_key.clone(), foreign_chains_config.clone()))
        .collect::<BTreeMap<_, _>>()
        .into()
}

fn foreign_chains_config(chains: &[ForeignChain]) -> dtos::ForeignChainsConfig {
    chains.iter().copied().collect::<BTreeSet<_>>().into()
}
