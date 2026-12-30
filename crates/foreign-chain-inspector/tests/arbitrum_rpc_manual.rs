pub mod common;

use foreign_chain_inspector::Verdict;
use foreign_chain_inspector::{
    EthereumFinality, ForeignChainInspector, NetworkFingerprintInspector,
    arbitrum::{
        ArbitrumBlockHash, ArbitrumTransactionHash, MAINNET_CHAIN_ID,
        inspector::{ArbitrumExtractedValue, ArbitrumExtractor, ArbitrumInspector},
    },
};
use std::assert_matches;

const ARBITRUM_RPC_URL: &str = "https://arb1.arbitrum.io/rpc";

#[tokio::test]
#[ignore = "manual test to sanity check against live Arbitrum RPC provider"]
async fn inspector_extracts_block_hash_against_live_rpc_provider() {
    // given
    let threshold = EthereumFinality::Finalized;

    // Example transaction on Arbitrum One with 3 logs;
    // https://arbiscan.io/tx/0x8f1f497285dcf54624cba2c3dd46d13e25fc83466033c139e77e4dce12a1e484
    let transaction_id: ArbitrumTransactionHash =
        "8f1f497285dcf54624cba2c3dd46d13e25fc83466033c139e77e4dce12a1e484"
            .parse()
            .unwrap();
    let expected_block_hash: ArbitrumBlockHash =
        "da0e369bfb9688ca4591604104e4f2953329542bfb3bc0d0c94686b5ad798c1c"
            .parse()
            .unwrap();

    let http_client = foreign_chain_rpc_factory::build_http_client(
        &mpc_node_config::ForeignChainProviderConfig {
            rpc_url: ARBITRUM_RPC_URL.to_string(),
            auth: mpc_node_config::AuthConfig::None,
        },
        common::RPC_REQUEST_TIMEOUT,
    )
    .unwrap();
    let inspector = ArbitrumInspector::new(http_client);

    // when
    let extracted_values = inspector
        .extract(
            transaction_id,
            threshold,
            vec![
                ArbitrumExtractor::BlockHash,
                ArbitrumExtractor::Log { log_index: 0 },
                ArbitrumExtractor::Log { log_index: 1 },
                ArbitrumExtractor::Log { log_index: 2 },
            ],
        )
        .await
        .expect("extract should succeed");
    let Verdict::Extracted(extracted_values) = extracted_values else {
        panic!("expected extracted values, got: {extracted_values}");
    };

    // then
    assert_eq!(extracted_values.len(), 4);
    assert_eq!(
        extracted_values[0],
        ArbitrumExtractedValue::BlockHash(expected_block_hash)
    );
    assert_matches!(extracted_values[1], ArbitrumExtractedValue::Log(_));
    assert_matches!(extracted_values[2], ArbitrumExtractedValue::Log(_));
    assert_matches!(extracted_values[3], ArbitrumExtractedValue::Log(_));
}

/// As shipped in `expected_network_fingerprint`.
const EXPECTED_NETWORK_FINGERPRINT: u64 = MAINNET_CHAIN_ID;

#[tokio::test]
#[ignore = "manual test to sanity check against live Arbitrum RPC provider"]
async fn network_fingerprint_matches_the_shipped_config_value_against_live_rpc_provider() {
    // given
    let http_client = foreign_chain_rpc_factory::build_http_client(
        &mpc_node_config::ForeignChainProviderConfig {
            rpc_url: ARBITRUM_RPC_URL.to_string(),
            auth: mpc_node_config::AuthConfig::None,
        },
        common::RPC_REQUEST_TIMEOUT,
    )
    .unwrap();
    let inspector = ArbitrumInspector::new(http_client);

    // when
    let fingerprint = inspector
        .network_fingerprint()
        .await
        .expect("network_fingerprint should succeed");

    // then
    assert_eq!(
        fingerprint.to_string(),
        EXPECTED_NETWORK_FINGERPRINT.to_string()
    );
}
