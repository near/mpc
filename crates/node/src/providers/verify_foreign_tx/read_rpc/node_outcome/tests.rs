use std::assert_matches;
use std::collections::BTreeMap;
use std::num::{NonZeroU64, NonZeroUsize};

use httpmock::prelude::*;
use httpmock::{HttpMockRequest, HttpMockResponse};
use mpc_node_config::foreign_chains::RpcProviderName;
use mpc_node_config::{AuthConfig, ForeignChainConfig, ForeignChainProviderConfig};
use rstest::rstest;

use super::*;
use crate::foreign_chain_rpc_policy::RpcQuorumError;
use crate::providers::verify_foreign_tx::inspect_request::tests::chain_fixtures;

const ALCHEMY: (&str, &str) = ("alchemy", "https://eth.alchemy.com/");
const INFURA: (&str, &str) = ("infura", "https://eth.infura.io/");
const OWN_NODE: (&str, &str) = ("own-node", "https://rpc.example.org/");

fn chain_config(providers: &[(&str, &str)]) -> ForeignChainConfig {
    let providers: BTreeMap<RpcProviderName, ForeignChainProviderConfig> = providers
        .iter()
        .map(|(name, rpc_url)| {
            (
                RpcProviderName::from(name.to_string()),
                ForeignChainProviderConfig {
                    rpc_url: rpc_url.to_string(),
                    auth: AuthConfig::None,
                },
            )
        })
        .collect();
    ForeignChainConfig {
        timeout_sec: NonZeroU64::new(1).unwrap(),
        max_retries: NonZeroU64::new(1).unwrap(),
        expected_network_fingerprint: None,
        providers: providers.try_into().unwrap(),
    }
}

fn ethereum_config(providers: &[(&str, &str)]) -> ForeignChainsConfig {
    ForeignChainsConfig {
        ethereum: Some(chain_config(providers)),
        ..Default::default()
    }
}

fn ethereum_whitelist(providers: &[(&str, &str)], quorum: u64) -> ForeignChainWhitelist {
    let providers: BTreeMap<dtos::ProviderId, dtos::ProviderConfig> = providers
        .iter()
        .map(|(id, base_url)| {
            (
                dtos::ProviderId(id.to_string()),
                dtos::ProviderConfig {
                    base_url: base_url.to_string(),
                    auth_scheme: dtos::AuthScheme::None,
                    chain_routing: dtos::ChainRouting::Embedded,
                },
            )
        })
        .collect();
    BTreeMap::from([(
        dtos::ForeignChain::Ethereum,
        dtos::ChainEntry {
            providers: providers.try_into().unwrap(),
            quorum,
        },
    )])
}

const EXPECTED_BLOCK_HASH: u8 = 0xef;
const OTHER_BLOCK_HASH: u8 = 0xbb;

#[derive(Clone, Copy)]
enum ProviderReply {
    BlockHash(u8),
    ServerError,
}

fn must_start_ethereum_provider(reply: ProviderReply) -> MockServer {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST);
        then.respond_with(move |request: &HttpMockRequest| {
            let ProviderReply::BlockHash(byte) = reply else {
                return HttpMockResponse::builder().status(500).build();
            };
            let block_hash = format!("0x{}", format!("{byte:02x}").repeat(32));
            let body: serde_json::Value = serde_json::from_slice(request.body().as_ref()).unwrap();
            let result = match body["method"].as_str().unwrap() {
                "eth_getTransactionReceipt" => serde_json::json!({
                    "transactionHash": body["params"][0],
                    "blockHash": block_hash,
                    "blockNumber": "0xa",
                    "status": "0x1",
                    "logs": [],
                }),
                "eth_getBlockByNumber" => serde_json::json!({
                    "number": if body["params"][0] == "finalized" { "0x64" } else { "0xa" },
                    "hash": block_hash,
                }),
                other => panic!("unexpected ethereum rpc method: {other}"),
            };
            let response =
                serde_json::json!({ "jsonrpc": "2.0", "result": result, "id": body["id"] });
            HttpMockResponse::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(response.to_string())
                .build()
        });
    });
    server
}

fn block_hash_request() -> dtos::ForeignChainRpcRequest {
    dtos::ForeignChainRpcRequest::Ethereum(dtos::EvmRpcRequest {
        tx_id: dtos::EvmTxId([0xab; 32]),
        extractors: [dtos::EvmExtractor::BlockHash].into(),
        finality: dtos::EvmFinality::Finalized,
    })
}

fn below_quorum_of_two() -> NoRpcQuorumError {
    NoRpcQuorumError::Unreachable {
        chain: dtos::ForeignChain::Ethereum,
        source: RpcQuorumError::BelowQuorum {
            required: NonZeroUsize::new(2).unwrap(),
            conforming: 1,
        },
    }
}

async fn find(
    config: &ForeignChainsConfig,
    whitelist: ForeignChainWhitelist,
    request: &dtos::ForeignChainRpcRequest,
    expected_values: &[dtos::ExtractedValue],
) -> Result<NodeOutcome, CannotInspect> {
    let inspectors = ForeignChainInspectors::build(config).unwrap();
    let (_sender, whitelist) = watch::channel(whitelist);
    find_node_outcome(&inspectors, config, &whitelist, request, expected_values).await
}

#[rstest]
#[case::verified(
    ProviderReply::BlockHash(EXPECTED_BLOCK_HASH),
    ProviderReply::BlockHash(EXPECTED_BLOCK_HASH),
    NodeOutcome::Verified
)]
#[case::negative(
    ProviderReply::BlockHash(OTHER_BLOCK_HASH),
    ProviderReply::BlockHash(OTHER_BLOCK_HASH),
    NodeOutcome::Negative
)]
#[case::providers_disagree(
    ProviderReply::BlockHash(EXPECTED_BLOCK_HASH),
    ProviderReply::BlockHash(OTHER_BLOCK_HASH),
    NodeOutcome::Inconclusive
)]
#[case::below_quorum(
    ProviderReply::BlockHash(EXPECTED_BLOCK_HASH),
    ProviderReply::ServerError,
    NodeOutcome::Inconclusive
)]
#[tokio::test]
async fn node_outcome__should_compare_provider_answers_with_expected_values(
    #[case] alchemy_reply: ProviderReply,
    #[case] infura_reply: ProviderReply,
    #[case] expected: NodeOutcome,
) {
    // Given
    let alchemy = must_start_ethereum_provider(alchemy_reply);
    let infura = must_start_ethereum_provider(infura_reply);
    let alchemy_url = alchemy.url("/alchemy/");
    let infura_url = infura.url("/infura/");
    let providers = [
        ("alchemy", alchemy_url.as_str()),
        ("infura", infura_url.as_str()),
    ];

    // When
    let outcome = find(
        &ethereum_config(&providers),
        ethereum_whitelist(&providers, 2),
        &block_hash_request(),
        &[dtos::ExtractedValue::EvmExtractedValue(
            dtos::EvmExtractedValue::BlockHash(dtos::Hash256([EXPECTED_BLOCK_HASH; 32])),
        )],
    )
    .await;

    // Then
    assert_matches!(outcome, Ok(outcome) if outcome == expected);
}

#[rstest]
#[case::one_configured_provider(
    ethereum_config(&[ALCHEMY]),
    ethereum_whitelist(&[ALCHEMY, INFURA], 2),
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    below_quorum_of_two(),
)]
#[case::one_whitelisted_provider(
    ethereum_config(&[ALCHEMY, OWN_NODE]),
    ethereum_whitelist(&[ALCHEMY, INFURA], 2),
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    below_quorum_of_two(),
)]
#[case::not_configured(
    ForeignChainsConfig::default(),
    ethereum_whitelist(&[ALCHEMY, INFURA], 1),
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    NoRpcQuorumError::NotConfigured { chain: dtos::ForeignChain::Ethereum },
)]
#[case::not_whitelisted(
    ethereum_config(&[ALCHEMY, INFURA]),
    BTreeMap::new(),
    chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
    NoRpcQuorumError::NotWhitelisted { chain: dtos::ForeignChain::Ethereum },
)]
#[case::ton(
    ethereum_config(&[ALCHEMY, INFURA]),
    ethereum_whitelist(&[ALCHEMY, INFURA], 1),
    chain_fixtures::ton_request(),
    NoRpcQuorumError::NotConfigured { chain: dtos::ForeignChain::Ton },
)]
#[tokio::test]
async fn node_outcome__should_report_cannot_inspect_without_rpc_quorum(
    #[case] config: ForeignChainsConfig,
    #[case] whitelist: ForeignChainWhitelist,
    #[case] request: dtos::ForeignChainRpcRequest,
    #[case] expected: NoRpcQuorumError,
) {
    // When
    let outcome = find(&config, whitelist, &request, &[]).await;

    // Then
    assert_matches!(outcome, Err(CannotInspect::NoRpcQuorum(error)) if error == expected);
}

#[rstest]
#[case::value_of_another_chain(vec![chain_fixtures::starknet_block_hash()])]
#[case::second_value_of_another_chain(vec![chain_fixtures::evm_block_hash(), chain_fixtures::starknet_block_hash()])]
#[tokio::test]
async fn node_outcome__should_report_cannot_inspect_for_unconvertible_expected_value(
    #[case] expected_values: Vec<dtos::ExtractedValue>,
) {
    // Given
    let config = ethereum_config(&[ALCHEMY, INFURA]);
    let request = chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum);

    // When
    let outcome = find(
        &config,
        ethereum_whitelist(&[ALCHEMY, INFURA], 2),
        &request,
        &expected_values,
    )
    .await;

    // Then
    assert_matches!(
        outcome,
        Err(CannotInspect::Conversion(
            ConversionError::ValueOfAnotherChain {
                context: "EvmExtractedValue"
            }
        ))
    );
}

#[rstest]
#[case::verified(Ok(ConclusiveOutcome::Verified), dtos::ReadRpcOutcome::Verified {})]
#[case::negative(Ok(ConclusiveOutcome::Negative), dtos::ReadRpcOutcome::Negative {})]
#[case::providers_disagree(
    Err(Inconclusive::ProvidersDisagree),
    dtos::ReadRpcOutcome::Inconclusive {}
)]
#[case::sub_quorum(
    Err(Inconclusive::SubQuorum { agreeing: 1, required: NonZeroUsize::new(2).unwrap() }),
    dtos::ReadRpcOutcome::Inconclusive {}
)]
fn node_outcome__should_map_fan_out_outcome_to_read_rpc_outcome(
    #[case] fan_out_outcome: Result<ConclusiveOutcome, Inconclusive>,
    #[case] expected: dtos::ReadRpcOutcome,
) {
    // When
    let outcome = dtos::ReadRpcOutcome::from(NodeOutcome::from(fan_out_outcome));

    // Then
    assert_eq!(outcome, expected);
}
