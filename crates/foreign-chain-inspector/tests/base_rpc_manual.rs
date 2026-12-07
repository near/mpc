pub mod common;

use foreign_chain_inspector::Verdict;
use foreign_chain_inspector::{
    EthereumFinality, ForeignChainInspector, NetworkFingerprintInspector,
    base::{
        BaseBlockHash, BaseTransactionHash, MAINNET_CHAIN_ID,
        inspector::{BaseExtractedValue, BaseExtractor, BaseInspector},
    },
};
use std::assert_matches;

const BASE_RPC_URL: &str = "https://mainnet.base.org";

#[tokio::test]
#[ignore = "manual test to sanity check against live Base RPC provider"]
async fn inspector_extracts_block_hash_against_live_rpc_provider() {
    // given
    let threshold = EthereumFinality::Finalized;

    // Example transaction on Base mainnet (block 33554432) with 16 logs;
    // https://basescan.org/tx/0xa11eaa1236e80f26ddc7aca164f2ba4c6c2726405cb12b1aa8f52c520bad99e1
    let transaction_id: BaseTransactionHash =
        "a11eaa1236e80f26ddc7aca164f2ba4c6c2726405cb12b1aa8f52c520bad99e1"
            .parse()
            .unwrap();
    let expected_block_hash: BaseBlockHash =
        "b8488c9272c547c45e63ea76cc2d1c927c8f888e2721f790b14db996b6cc6aca"
            .parse()
            .unwrap();

    let http_client = foreign_chain_rpc_factory::build_http_client(
        &mpc_node_config::ForeignChainProviderConfig {
            rpc_url: BASE_RPC_URL.to_string(),
            auth: mpc_node_config::AuthConfig::None,
        },
        common::RPC_REQUEST_TIMEOUT,
    )
    .unwrap();
    let inspector = BaseInspector::new(http_client);

    // when
    let extracted_values = inspector
        .extract(
            transaction_id,
            threshold,
            vec![
                BaseExtractor::BlockHash,
                BaseExtractor::Log { log_index: 0 },
                BaseExtractor::Log { log_index: 1 },
                BaseExtractor::Log { log_index: 2 },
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
        BaseExtractedValue::BlockHash(expected_block_hash)
    );
    assert_matches!(extracted_values[1], BaseExtractedValue::Log(_));
    assert_matches!(extracted_values[2], BaseExtractedValue::Log(_));
    assert_matches!(extracted_values[3], BaseExtractedValue::Log(_));
}

/// As shipped in `expected_network_fingerprint`.
const EXPECTED_NETWORK_FINGERPRINT: u64 = MAINNET_CHAIN_ID;

#[tokio::test]
#[ignore = "manual test to sanity check against live Base RPC provider"]
async fn network_fingerprint_matches_the_shipped_config_value_against_live_rpc_provider() {
    // given
    let http_client = foreign_chain_rpc_factory::build_http_client(
        &mpc_node_config::ForeignChainProviderConfig {
            rpc_url: BASE_RPC_URL.to_string(),
            auth: mpc_node_config::AuthConfig::None,
        },
        common::RPC_REQUEST_TIMEOUT,
    )
    .unwrap();
    let inspector = BaseInspector::new(http_client);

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
