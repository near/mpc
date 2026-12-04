#![allow(non_snake_case)]

pub mod common;

use crate::common::provider_answers;

use foreign_chain_inspector::Verdict;
use std::{assert_matches, time::Duration};

use foreign_chain_inspector::{
    ForeignChainInspectionError, ForeignChainInspector, NetworkFingerprint,
    NetworkFingerprintInspector,
    aptos::{
        AptosExtractedValue, AptosTransactionHash, MAINNET_CHAIN_ID,
        inspector::{AptosExtractor, AptosFinality, AptosInspector},
    },
};
use foreign_chain_rpc_interfaces::aptos::{
    AptosRpcClient, AptosRpcError, LedgerInfoResponse, ReqwestAptosClient, TransactionResponse,
};
use httpmock::prelude::*;
use near_mpc_contract_interface::types::{AptosAddress, AptosEvent};
use proptest::arbitrary;
use proptest::prelude::*;
use rstest::rstest;

const TIMEOUT: Duration = Duration::from_secs(5);

fn tx_id() -> AptosTransactionHash {
    AptosTransactionHash::from([0xab; 32])
}

fn tx_hash_hex() -> String {
    format!("0x{}", "ab".repeat(32))
}

/// The REST resource path the client is expected to hit. Every mock matches on it, which also
/// verifies the `/v1` segment from the base URL is not doubled.
fn tx_path() -> String {
    format!("/v1/transactions/by_hash/{}", tx_hash_hex())
}

fn inspector_for(server: &MockServer) -> AptosInspector<ReqwestAptosClient> {
    let client = ReqwestAptosClient::new(server.url("/v1"), None, TIMEOUT);
    AptosInspector::new(client)
}

fn ledger_info_body(chain_id: u64) -> serde_json::Value {
    serde_json::json!({
        "chain_id": chain_id,
        "ledger_version": "2915317",
    })
}

fn committed_user_tx_body() -> serde_json::Value {
    serde_json::json!({
        "type": "user_transaction",
        "hash": tx_hash_hex(),
        "sender": "0x1",
        "sequence_number": "7",
        "gas_used": "57",
        "success": true,
        "vm_status": "Executed successfully",
        "version": "5670430862",
        "events": [
            {
                "guid": { "creation_number": "2", "account_address": "0x1" },
                "sequence_number": "5",
                // Long-form address: the inspector must normalize it to `0xdeadbeef::…`.
                "type": format!("0x{}deadbeef::bridge::InitTransfer", "0".repeat(56)),
                // Intentionally unsorted keys: the inspector must emit them sorted.
                "data": { "z_amount": "100", "a_recipient": "alice.near" }
            }
        ]
    })
}

#[tokio::test]
async fn extract__should_return_normalized_event_via_rest_client() {
    // Given
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(200)
            .header("content-type", "application/json")
            .json_body(committed_user_tx_body());
    });
    let inspector = inspector_for(&server);

    // When
    let extracted_values = inspector
        .extract(
            tx_id(),
            AptosFinality::Committed,
            vec![AptosExtractor::Event { event_index: 0 }],
        )
        .await
        .expect("extract should succeed");

    // Then — type_tag address trimmed to short form, data keys sorted.
    let mut framework_address = [0u8; 32];
    framework_address[31] = 1;
    assert_eq!(
        extracted_values,
        Verdict::Extracted(vec![AptosExtractedValue::Event(AptosEvent {
            account_address: AptosAddress(framework_address),
            sequence_number: 5,
            type_tag: "0xdeadbeef::bridge::InitTransfer".to_string(),
            data: r#"{"a_recipient":"alice.near","z_amount":"100"}"#.to_string(),
        })]),
    );
    mock.assert();
}

#[tokio::test]
async fn extract__should_send_auth_header_when_configured() {
    // Given — the mock only matches when the auth header is present.
    let server = MockServer::start();
    let mock = server.mock(|when, then| {
        when.method(GET)
            .path(tx_path())
            .header("api-key", "secret-token");
        then.status(200)
            .header("content-type", "application/json")
            .json_body(committed_user_tx_body());
    });
    let auth_header = Some((
        http::HeaderName::from_static("api-key"),
        http::HeaderValue::from_static("secret-token"),
    ));
    let client = ReqwestAptosClient::new(server.url("/v1"), auth_header, TIMEOUT);
    let inspector = AptosInspector::new(client);

    // When
    let result = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    result.expect("extract should succeed when the auth header is sent");
    mock.assert();
}

#[tokio::test]
async fn extract__should_return_not_finalized_for_pending_transaction() {
    // Given — a pending body: no execution result, no events.
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(200)
            .header("content-type", "application/json")
            .json_body(serde_json::json!({
                "type": "pending_transaction",
                "hash": tx_hash_hex(),
                "sender": "0x1",
                "sequence_number": "7",
                "payload": { "type": "entry_function_payload" }
            }));
    });
    let inspector = inspector_for(&server);

    // When
    let response = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    assert_matches!(response, Err(ForeignChainInspectionError::NotFinalized));
}

#[tokio::test]
async fn extract__should_return_transaction_not_found_on_404() {
    // Given
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(404)
            .header("content-type", "application/json")
            .json_body(serde_json::json!({
                "message": "transaction not found",
                "error_code": "transaction_not_found"
            }));
    });
    let inspector = inspector_for(&server);

    // When
    let response = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    assert_matches!(response, Ok(Verdict::TransactionNotFound));
}

#[rstest]
#[case::forbidden(403, false)]
#[case::internal_error(500, true)]
#[tokio::test]
async fn extract__should_classify_http_errors_by_status(
    #[case] status: u16,
    #[case] expected_transient: bool,
) {
    // Given
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(status);
    });
    let inspector = inspector_for(&server);

    // When
    let response = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    let error = response.expect_err("extract should fail");
    match expected_transient {
        true => assert_matches!(error, ForeignChainInspectionError::RpcRequestFailed(_)),
        false => assert_matches!(error, ForeignChainInspectionError::RpcRequestRejected(_)),
    }
    assert_eq!(error.is_transient(), expected_transient);
}

#[tokio::test]
async fn extract__should_reject_a_response_that_does_not_carry_the_resource() {
    // Given
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(200)
            .header("content-type", "text/html")
            .body("<html><body>Sign in to continue</body></html>");
    });
    let inspector = inspector_for(&server);

    // When
    let response = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    let error = response.expect_err("extract should fail");
    assert_matches!(error, ForeignChainInspectionError::MalformedRpcResponse(_));
    assert!(!error.is_transient());
}

#[tokio::test]
async fn extract__should_reject_response_with_mismatched_hash() {
    // Given — the backend echoes a different transaction than queried.
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path(tx_path());
        then.status(200)
            .header("content-type", "application/json")
            .json_body(serde_json::json!({
                "type": "user_transaction",
                "hash": format!("0x{}", "cd".repeat(32)),
                "success": true,
                "events": []
            }));
    });
    let inspector = inspector_for(&server);

    // When
    let response = inspector
        .extract(tx_id(), AptosFinality::Committed, vec![])
        .await;

    // Then
    assert_matches!(
        response,
        Err(ForeignChainInspectionError::InconsistentRpcResponse { .. })
    );
}

#[tokio::test]
async fn network_fingerprint__should_ask_the_rest_root_for_the_ledger_chain_id() {
    // Given
    let server = MockServer::start_async().await;
    let mock = server
        .mock_async(|when, then| {
            when.method(GET).path("/v1");
            then.status(200)
                .json_body(ledger_info_body(MAINNET_CHAIN_ID));
        })
        .await;
    let inspector = inspector_for(&server);

    // When
    let fingerprint = inspector
        .network_fingerprint()
        .await
        .expect("network_fingerprint should succeed");

    // Then
    mock.assert_async().await;
    assert_eq!(fingerprint.to_string(), "1");
}

/// Parses a body as [`ReqwestAptosClient`] parses a successful answer, without HTTP.
struct RawBodyAptosClient {
    body: Vec<u8>,
}

impl RawBodyAptosClient {
    fn answering(bodies: Vec<Vec<u8>>) -> Self {
        let [body] = <[Vec<u8>; 1]>::try_from(bodies).unwrap();
        Self { body }
    }
}

impl AptosRpcClient for RawBodyAptosClient {
    async fn get_transaction_by_hash(
        &self,
        _tx_hash_hex: &str,
    ) -> Result<TransactionResponse, AptosRpcError> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    async fn get_ledger_info(&self) -> Result<LedgerInfoResponse, AptosRpcError> {
        Ok(serde_json::from_slice(&self.body)?)
    }
}

fn any_aptos_address() -> impl Strategy<Value = String> {
    prop_oneof!["(0x)?[0-9a-fA-F]{0,66}", arbitrary::any::<String>()]
}

fn any_type_tag() -> impl Strategy<Value = String> {
    let struct_tag = "0x[0-9a-fA-F]{0,66}::[a-zA-Z_][a-zA-Z0-9_]{0,8}::[a-zA-Z_][a-zA-Z0-9_]{0,8}";
    prop_oneof![
        struct_tag,
        (struct_tag, prop::collection::vec(struct_tag, 0..3))
            .prop_map(|(head, arguments)| format!("{head}<{}>", arguments.join(", "))),
        arbitrary::any::<String>(),
    ]
}

fn any_event_body() -> impl Strategy<Value = serde_json::Value> {
    (
        any_aptos_address(),
        prop_oneof![
            arbitrary::any::<u64>().prop_map(|number| number.to_string()),
            arbitrary::any::<String>()
        ],
        any_type_tag(),
        provider_answers::any_json(),
    )
        .prop_map(|(account_address, sequence_number, event_type, data)| {
            serde_json::json!({
                "guid": { "creation_number": "0", "account_address": account_address },
                "sequence_number": sequence_number,
                "type": event_type,
                "data": data,
            })
        })
}

/// Usually builds a successful transaction with the requested hash, so most answers reach the
/// event checks.
fn any_transaction_body() -> impl Strategy<Value = serde_json::Value> {
    (
        prop_oneof![
            12 => Just("user_transaction".to_string()),
            1 => Just("pending_transaction".to_string()),
            1 => arbitrary::any::<String>(),
        ],
        prop_oneof![12 => Just(tx_hash_hex()), 1 => "(0x)?[0-9a-fA-F]{0,66}", 1 => arbitrary::any::<String>()],
        prop_oneof![18 => Just(Some(true)), 1 => Just(Some(false)), 1 => Just(None)],
        prop::collection::vec(any_event_body(), 0..4),
    )
        .prop_map(|(transaction_type, hash, success, events)| {
            serde_json::json!({
                "type": transaction_type,
                "hash": hash,
                "success": success,
                "events": events,
            })
        })
}

fn any_extractors() -> impl Strategy<Value = Vec<AptosExtractor>> {
    let event_index = prop_oneof![9 => 0usize..2, 1 => arbitrary::any::<usize>()];
    prop::collection::vec(
        event_index.prop_map(|event_index| AptosExtractor::Event { event_index }),
        0..4,
    )
}

fn extract_from_bodies(
    bodies: Vec<Vec<u8>>,
    extractors: Vec<AptosExtractor>,
) -> Result<Verdict<AptosExtractedValue>, ForeignChainInspectionError> {
    let inspector = AptosInspector::new(RawBodyAptosClient::answering(bodies));
    provider_answers::block_on(inspector.extract(tx_id(), AptosFinality::Committed, extractors))
}

proptest! {
    #[test]
    fn extract__should_reject_a_malformed_answer(
        bodies in provider_answers::with_one_malformed(vec![committed_user_tx_body()]),
    ) {
        // When
        let result = extract_from_bodies(bodies, vec![AptosExtractor::Event { event_index: 0 }]);

        // Then
        assert_matches!(result, Err(ForeignChainInspectionError::MalformedRpcResponse(_)));
    }

    #[test]
    fn extract__should_not_panic_on_any_answer(
        bodies in prop_oneof![
            3 => any_transaction_body().prop_map(|body| vec![serde_json::to_vec(&body).unwrap()]),
            1 => provider_answers::with_one_mutated(vec![committed_user_tx_body()]),
            1 => provider_answers::any_body().prop_map(|body| vec![body]),
        ],
        extractors in any_extractors(),
    ) {
        // When
        let _ = extract_from_bodies(bodies, extractors);
    }

    #[test]
    fn network_fingerprint__should_accept_any_chain_id(chain_id in arbitrary::any::<u64>()) {
        // Given
        let body = serde_json::to_vec(&ledger_info_body(chain_id)).unwrap();
        let inspector = AptosInspector::new(RawBodyAptosClient { body });

        // When
        let fingerprint = provider_answers::block_on(inspector.network_fingerprint());

        // Then
        assert_eq!(fingerprint.unwrap(), NetworkFingerprint::new(chain_id.to_string()));
    }

    #[test]
    fn network_fingerprint__should_reject_a_malformed_answer(
        bodies in provider_answers::with_one_malformed(vec![ledger_info_body(MAINNET_CHAIN_ID)]),
    ) {
        // Given
        let inspector = AptosInspector::new(RawBodyAptosClient::answering(bodies));

        // When
        let fingerprint = provider_answers::block_on(inspector.network_fingerprint());

        // Then
        assert_matches!(fingerprint, Err(ForeignChainInspectionError::MalformedRpcResponse(_)));
    }
}
