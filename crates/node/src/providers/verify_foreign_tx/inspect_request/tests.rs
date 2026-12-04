use std::collections::BTreeMap;
use std::num::{NonZeroU64, NonZeroUsize};

use mpc_node_config::foreign_chains::RpcProviderName;
use mpc_node_config::{
    AuthConfig, ForeignChainConfig, ForeignChainProviderConfig, ForeignChainsConfig,
};
use rstest::rstest;

use super::*;

pub(crate) mod chain_fixtures;

fn every_chain_config() -> ForeignChainsConfig {
    let config = || {
        Some(ForeignChainConfig {
            timeout_sec: NonZeroU64::new(1).unwrap(),
            max_retries: NonZeroU64::new(1).unwrap(),
            expected_network_fingerprint: None,
            providers: BTreeMap::from([(
                RpcProviderName::from("alchemy".to_string()),
                ForeignChainProviderConfig {
                    rpc_url: "https://eth.alchemy.com/".to_string(),
                    auth: AuthConfig::None,
                },
            )])
            .try_into()
            .unwrap(),
        })
    };
    ForeignChainsConfig {
        ethereum: config(),
        abstract_chain: config(),
        bnb: config(),
        base: config(),
        arbitrum: config(),
        polygon: config(),
        hyper_evm: config(),
        avalanche: config(),
        adi: config(),
        starknet: config(),
        aptos: config(),
        sui: config(),
        solana: config(),
        fogo: config(),
        ..Default::default()
    }
}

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
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    chain_fixtures::evm_values()
)]
#[case::abstract_chain(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Abstract),
    chain_fixtures::evm_values()
)]
#[case::bnb(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Bnb),
    chain_fixtures::evm_values()
)]
#[case::base(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Base),
    chain_fixtures::evm_values()
)]
#[case::arbitrum(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Arbitrum),
    chain_fixtures::evm_values()
)]
#[case::polygon(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Polygon),
    chain_fixtures::evm_values()
)]
#[case::hyper_evm(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::HyperEvm),
    chain_fixtures::evm_values()
)]
#[case::avalanche(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Avalanche),
    chain_fixtures::evm_values()
)]
#[case::adi(
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Adi),
    chain_fixtures::evm_values()
)]
#[case::starknet(chain_fixtures::starknet_request(), chain_fixtures::starknet_values())]
#[case::aptos(chain_fixtures::aptos_request(), chain_fixtures::aptos_values())]
#[case::sui(chain_fixtures::sui_request(), chain_fixtures::sui_values())]
#[case::solana(
    chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Solana),
    chain_fixtures::svm_values()
)]
#[case::fogo(
    chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Fogo),
    chain_fixtures::svm_values()
)]
#[tokio::test]
async fn inspect_request__should_convert_the_expected_values_of_every_chain_one_to_one(
    #[case] request: dtos::ForeignChainRpcRequest,
    #[case] expected_values: Vec<dtos::ExtractedValue>,
) {
    // Given
    let inspectors = ForeignChainInspectors::build(&every_chain_config()).unwrap();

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
    let inspectors = ForeignChainInspectors::build(&every_chain_config()).unwrap();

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
