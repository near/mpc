use std::num::NonZeroUsize;

use mpc_node_config::ForeignChainsConfig;
use near_mpc_contract_interface::types::ForeignChain::*;
use rstest::rstest;

use super::*;
use crate::providers::verify_foreign_tx::tests as provider_tests;

pub(crate) mod chain_fixtures;

fn any_quorum() -> RpcQuorum {
    RpcQuorum {
        required: NonZeroUsize::MIN,
        whitelisted: Default::default(),
    }
}

/// Converts the expected values to the chain's own type and back, without any RPC call.
struct RoundTripExpectedValues<'values>(&'values [dtos::ExtractedValue]);

impl InspectWithFanOut for RoundTripExpectedValues<'_> {
    type Output = Vec<dtos::ExtractedValue>;
    type Error = anyhow::Error;

    async fn inspect<Inspector: InspectInFanOut>(
        self,
        _: &MeasuredFanOut<Inspector>,
        _: &RpcQuorum,
        _: Inspector::TransactionId,
        _: Inspector::Finality,
        _: Vec<Inspector::Extractor>,
    ) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
        let values = self
            .0
            .iter()
            .cloned()
            .map(Inspector::ExtractedValue::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(values.into_iter().map(Into::into).collect())
    }
}

#[rstest]
#[case::ethereum(
    ForeignChainsConfig {
        ethereum: provider_tests::chain_config(Ethereum),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    chain_fixtures::evm_values()
)]
#[case::abstract_chain(
    ForeignChainsConfig {
        abstract_chain: provider_tests::chain_config(Abstract),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Abstract),
    chain_fixtures::evm_values()
)]
#[case::bnb(
    ForeignChainsConfig {
        bnb: provider_tests::chain_config(Bnb),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Bnb),
    chain_fixtures::evm_values()
)]
#[case::base(
    ForeignChainsConfig {
        base: provider_tests::chain_config(Base),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Base),
    chain_fixtures::evm_values()
)]
#[case::arbitrum(
    ForeignChainsConfig {
        arbitrum: provider_tests::chain_config(Arbitrum),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Arbitrum),
    chain_fixtures::evm_values()
)]
#[case::polygon(
    ForeignChainsConfig {
        polygon: provider_tests::chain_config(Polygon),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Polygon),
    chain_fixtures::evm_values()
)]
#[case::hyper_evm(
    ForeignChainsConfig {
        hyper_evm: provider_tests::chain_config(HyperEvm),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::HyperEvm),
    chain_fixtures::evm_values()
)]
#[case::avalanche(
    ForeignChainsConfig {
        avalanche: provider_tests::chain_config(Avalanche),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Avalanche),
    chain_fixtures::evm_values()
)]
#[case::adi(
    ForeignChainsConfig {
        adi: provider_tests::chain_config(Adi),
        ..Default::default()
    },
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Adi),
    chain_fixtures::evm_values()
)]
#[case::starknet(
    ForeignChainsConfig {
        starknet: provider_tests::chain_config(Starknet),
        ..Default::default()
    },
    chain_fixtures::starknet_request(),
    chain_fixtures::starknet_values()
)]
#[case::aptos(
    ForeignChainsConfig {
        aptos: provider_tests::chain_config(Aptos),
        ..Default::default()
    },
    chain_fixtures::aptos_request(),
    chain_fixtures::aptos_values()
)]
#[case::sui(
    ForeignChainsConfig {
        sui: provider_tests::chain_config(Sui),
        ..Default::default()
    },
    chain_fixtures::sui_request(),
    chain_fixtures::sui_values()
)]
#[case::solana(
    ForeignChainsConfig {
        solana: provider_tests::chain_config(Solana),
        ..Default::default()
    },
    chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Solana),
    chain_fixtures::svm_values()
)]
#[case::fogo(
    ForeignChainsConfig {
        fogo: provider_tests::chain_config(Fogo),
        ..Default::default()
    },
    chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Fogo),
    chain_fixtures::svm_values()
)]
#[tokio::test]
async fn inspect_request__should_convert_the_expected_values_of_every_chain_one_to_one(
    #[case] only_the_request_chain: ForeignChainsConfig,
    #[case] request: dtos::ForeignChainRpcRequest,
    #[case] expected_values: Vec<dtos::ExtractedValue>,
) {
    // Given
    let inspectors = ForeignChainInspectors::build(&only_the_request_chain).unwrap();

    // When
    let round_trip = inspect_request(
        &inspectors,
        &any_quorum(),
        &request,
        RoundTripExpectedValues(&expected_values),
    )
    .await;

    // Then
    assert_eq!(round_trip.unwrap(), expected_values);
}

#[tokio::test]
async fn inspect_request__should_report_no_inspector_for_a_ton_request() {
    // Given
    let inspectors = ForeignChainInspectors::build(&provider_tests::every_chain_config()).unwrap();

    // When
    let outcome = inspect_request(
        &inspectors,
        &any_quorum(),
        &chain_fixtures::ton_request(),
        ExtractValues,
    )
    .await;

    // Then
    assert_eq!(
        outcome.unwrap_err().to_string(),
        "no inspector configured for Ton"
    );
}
