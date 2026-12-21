#![allow(non_snake_case)]

pub mod common;

use crate::common::{FixedResponseRpcClient, provider_answers};

use base64::Engine as _;
use foreign_chain_inspector::{
    ForeignChainInspectionError, ForeignChainInspector, NetworkFingerprintInspector,
    ProviderFailure, Verdict,
    svm::{
        SOLANA_MAINNET_GENESIS_HASH, SvmExtractedValue, SvmTransactionSignature,
        inspector::{SolanaInspector, SvmExtractor, SvmFinality},
    },
};
use jsonrpsee::core::client::{BatchResponse, ClientT, error::Error as RpcClientError};
use jsonrpsee::core::params::BatchRequestBuilder;
use near_mpc_contract_interface::types::{SvmAccount, SvmAddress, SvmInnerInstruction};
use proptest::arbitrary;
use proptest::prelude::*;
use rstest::rstest;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::{
    assert_matches,
    sync::atomic::{AtomicUsize, Ordering},
};

const TX_SLOT: u64 = 296_112_296;
const ACCOUNT_OWNER: SvmAddress = SvmAddress([8; 32]);

/// Like [`common::SequentialResponseMockClientBuilder`], but records each request's method and
/// params — the `common` mocks discard both, so they cannot pin what the inspector sends.
#[derive(Clone)]
struct RecordingClient(Arc<RecordingClientInner>);

struct RecordingClientInner {
    responses: Vec<serde_json::Value>,
    call_count: AtomicUsize,
    requests: Mutex<Vec<(String, serde_json::Value)>>,
}

impl RecordingClient {
    fn new(responses: Vec<serde_json::Value>) -> Self {
        Self(Arc::new(RecordingClientInner {
            responses,
            call_count: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        }))
    }

    fn requests(&self) -> Vec<(String, serde_json::Value)> {
        self.0.requests.lock().unwrap().clone()
    }
}

impl ClientT for RecordingClient {
    async fn request<R, Params>(&self, method: &str, params: Params) -> Result<R, RpcClientError>
    where
        R: serde::de::DeserializeOwned,
        Params: jsonrpsee::core::traits::ToRpcParams + Send,
    {
        let params = params
            .to_rpc_params()
            .map_err(RpcClientError::ParseError)?
            .map(|raw| serde_json::from_str(raw.get()).unwrap())
            .unwrap_or(serde_json::Value::Null);
        self.0
            .requests
            .lock()
            .unwrap()
            .push((method.to_string(), params));
        let call = self.0.call_count.fetch_add(1, Ordering::SeqCst);
        let response = self.0.responses.get(call).cloned().unwrap_or_else(|| {
            panic!(
                "mock client received call #{} but only {} responses were configured",
                call + 1,
                self.0.responses.len(),
            )
        });
        serde_json::from_value(response).map_err(RpcClientError::ParseError)
    }

    async fn notification<Params>(&self, _: &str, _: Params) -> Result<(), RpcClientError> {
        unimplemented!("notification() not used in tests")
    }

    async fn batch_request<'a, R>(
        &self,
        _: BatchRequestBuilder<'a>,
    ) -> Result<BatchResponse<'a, R>, RpcClientError>
    where
        R: serde::de::DeserializeOwned + std::fmt::Debug + 'a,
    {
        unimplemented!("batch_request() not used in tests")
    }
}

fn tx_id() -> SvmTransactionSignature {
    SvmTransactionSignature::from([7; 64])
}

fn key(byte: u8) -> String {
    bs58::encode([byte; 32]).into_string()
}

/// A confirmed, successful v0 transaction whose top-level instruction 1 produced two
/// inner instructions; account list = three static keys ++ one writable ++ one readonly.
fn confirmed_tx() -> serde_json::Value {
    json!({
        "slot": TX_SLOT,
        "transaction": {
            "signatures": [bs58::encode([7; 64]).into_string()],
            "message": {
                "accountKeys": [key(1), key(2), key(3)],
                "recentBlockhash": key(9),
                "instructions": [],
            },
        },
        "meta": {
            "err": null,
            "innerInstructions": [
                {
                    "index": 1,
                    "instructions": [
                        // References a static key (program) and a loaded one (account).
                        { "programIdIndex": 2, "accounts": [0, 3], "data": bs58::encode([0xde, 0xad, 0xbe, 0xef]).into_string(), "stackHeight": 2 },
                        { "programIdIndex": 4, "accounts": [], "data": "", "stackHeight": 3 },
                    ],
                },
            ],
            "loadedAddresses": { "writable": [key(4)], "readonly": [key(5)] },
        },
    })
}

fn account_info(data: &[u8]) -> serde_json::Value {
    account_info_at_slot(data, TX_SLOT + 10)
}

fn account_info_at_slot(data: &[u8], slot: u64) -> serde_json::Value {
    json!({
        "context": { "apiVersion": "2.0.15", "slot": slot },
        "value": {
            // Served by the RPC but deliberately not extracted: see `SvmAccount`.
            "lamports": 1_000_000u64,
            "owner": bs58::encode(ACCOUNT_OWNER.0).into_string(),
            "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"],
            "executable": false,
            "rentEpoch": u64::MAX,
            "space": data.len(),
        },
    })
}

fn inner_instruction_extractor() -> SvmExtractor {
    SvmExtractor::InnerInstruction {
        instruction_index: 1,
        inner_instruction_index: 0,
    }
}

fn account_state_extractor() -> SvmExtractor {
    SvmExtractor::AccountState {
        pubkey: SvmAddress([6; 32]),
    }
}

fn patched(
    mut response: serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
) -> serde_json::Value {
    *response.pointer_mut(pointer).unwrap() = value;
    response
}

fn resolved_inner_instruction() -> SvmExtractedValue {
    SvmExtractedValue::InnerInstruction(SvmInnerInstruction {
        program_id: SvmAddress([3; 32]),
        accounts: vec![SvmAddress([1; 32]), SvmAddress([4; 32])],
        data: vec![0xde, 0xad, 0xbe, 0xef],
    })
}

fn account_state(data: &[u8]) -> SvmExtractedValue {
    SvmExtractedValue::AccountState(SvmAccount {
        owner: ACCOUNT_OWNER,
        data: data.to_vec(),
    })
}

async fn extract_from(
    responses: Vec<serde_json::Value>,
    finality: SvmFinality,
    extractors: Vec<SvmExtractor>,
) -> Result<Verdict<SvmExtractedValue>, ForeignChainInspectionError> {
    SolanaInspector::new(RecordingClient::new(responses))
        .extract(tx_id(), finality, extractors)
        .await
}

#[rstest]
#[case::repeated_account(
    vec![6, 6],
    vec![confirmed_tx(), account_info(b"once")],
    vec![account_state(b"once"), account_state(b"once")],
    vec![key(6)],
)]
#[case::distinct_accounts(
    vec![6, 7],
    vec![
        confirmed_tx(),
        account_info(b"first"),
        patched(account_info(b"second"), "/value/owner", json!(key(9))),
    ],
    vec![
        account_state(b"first"),
        SvmExtractedValue::AccountState(SvmAccount {
            owner: SvmAddress([9; 32]),
            data: b"second".to_vec(),
        }),
    ],
    vec![key(6), key(7)],
)]
#[tokio::test]
async fn extract__should_read_each_distinct_account_once(
    #[case] pubkey_bytes: Vec<u8>,
    #[case] responses: Vec<serde_json::Value>,
    #[case] expected_values: Vec<SvmExtractedValue>,
    #[case] expected_reads: Vec<String>,
) {
    // Given
    let mock_client = RecordingClient::new(responses);
    let inspector = SolanaInspector::new(mock_client.clone());
    let extractors = pubkey_bytes
        .into_iter()
        .map(|byte| SvmExtractor::AccountState {
            pubkey: SvmAddress([byte; 32]),
        })
        .collect();

    // When
    let values = inspector
        .extract(tx_id(), SvmFinality::Confirmed, extractors)
        .await
        .unwrap()
        .into_extracted()
        .unwrap();

    // Then
    assert_eq!(values, expected_values);
    let account_reads: Vec<_> = mock_client
        .requests()
        .into_iter()
        .filter(|(method, _)| method == "getAccountInfo")
        .map(|(_, params)| params[0].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(account_reads, expected_reads);
}

#[tokio::test]
async fn extract__should_read_account_state_at_finalized_when_finality_is_finalized() {
    // Given — the only combination in which `Commitment::Finalized` reaches `getAccountInfo`.
    let mock_client = RecordingClient::new(vec![confirmed_tx(), account_info(b"rooted")]);
    let inspector = SolanaInspector::new(mock_client.clone());

    // When
    let values = inspector
        .extract(
            tx_id(),
            SvmFinality::Finalized,
            vec![account_state_extractor()],
        )
        .await
        .unwrap()
        .into_extracted()
        .unwrap();

    // Then
    assert_eq!(values, vec![account_state(b"rooted")]);
    // Asserted on the recorded params: decoded responses alone cannot show the commitment.
    let requests = mock_client.requests();
    assert_eq!(requests.len(), 2, "the rooted answer needs no second read");
    assert_eq!(requests[1].0, "getAccountInfo");
    assert_eq!(requests[1].1[1]["commitment"], "finalized");
    assert_eq!(requests[1].1[1]["encoding"], "base64");
}

#[rstest]
#[case::confirmed(SvmFinality::Confirmed, "confirmed")]
#[case::finalized(SvmFinality::Finalized, "finalized")]
#[tokio::test]
async fn extract__should_query_the_transaction_at_the_requested_commitment_with_version_zero(
    #[case] finality: SvmFinality,
    #[case] expected_commitment: &str,
) {
    // Given
    let mock_client = RecordingClient::new(vec![confirmed_tx()]);
    let inspector = SolanaInspector::new(mock_client.clone());

    // When
    inspector
        .extract(tx_id(), finality, vec![inner_instruction_extractor()])
        .await
        .unwrap();

    // Then — the commitment carries the finality check; without version 0 every v0
    // transaction errors.
    let requests = mock_client.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "getTransaction");
    let config = &requests[0].1[1];
    assert_eq!(config["commitment"], expected_commitment);
    assert_eq!(config["encoding"], "json");
    assert_eq!(config["maxSupportedTransactionVersion"], 0);
}

#[tokio::test]
async fn extract__should_return_not_finalized_when_the_transaction_is_only_confirmed() {
    // Given — null at `finalized`, then the same transaction at `confirmed`: it exists but
    // the provider has not rooted its slot.
    let mock_client = RecordingClient::new(vec![serde_json::Value::Null, confirmed_tx()]);
    let inspector = SolanaInspector::new(mock_client.clone());

    // When
    let response = inspector
        .extract(
            tx_id(),
            SvmFinality::Finalized,
            vec![inner_instruction_extractor()],
        )
        .await;

    // Then — "not final yet" is a transient verdict, not an error.
    assert_matches!(response, Err(ForeignChainInspectionError::NotFinalized));
    assert!(response.unwrap_err().is_transient());
    let requests = mock_client.requests();
    assert_eq!(requests[0].1[1]["commitment"], "finalized");
    assert_eq!(requests[1].1[1]["commitment"], "confirmed");
}

#[rstest]
#[case::resolved_inner_instruction(
    vec![confirmed_tx()],
    SvmFinality::Confirmed,
    vec![inner_instruction_extractor()],
    Verdict::Extracted(vec![resolved_inner_instruction()]),
)]
#[case::finalized_transaction_when_finality_is_finalized(
    vec![confirmed_tx()],
    SvmFinality::Finalized,
    vec![inner_instruction_extractor()],
    Verdict::Extracted(vec![resolved_inner_instruction()]),
)]
#[case::program_id_from_loaded_readonly_address_after_writable(
    vec![confirmed_tx()],
    SvmFinality::Confirmed,
    vec![SvmExtractor::InnerInstruction {
        instruction_index: 1,
        inner_instruction_index: 1,
    }],
    Verdict::Extracted(vec![SvmExtractedValue::InnerInstruction(SvmInnerInstruction {
        program_id: SvmAddress([5; 32]),
        accounts: vec![],
        data: vec![],
    })]),
)]
#[case::account_state(
    vec![confirmed_tx(), account_info(b"bridge message")],
    SvmFinality::Confirmed,
    vec![account_state_extractor()],
    Verdict::Extracted(vec![account_state(b"bridge message")]),
)]
#[case::account_read_answered_at_the_transaction_slot(
    vec![confirmed_tx(), account_info_at_slot(b"fresh", TX_SLOT)],
    SvmFinality::Confirmed,
    vec![account_state_extractor()],
    Verdict::Extracted(vec![account_state(b"fresh")]),
)]
#[case::values_in_extractor_order(
    vec![confirmed_tx(), account_info(&[0xca, 0xfe])],
    SvmFinality::Confirmed,
    vec![inner_instruction_extractor(), account_state_extractor()],
    Verdict::Extracted(vec![resolved_inner_instruction(), account_state(&[0xca, 0xfe])]),
)]
#[case::transaction_not_found_only_when_neither_commitment_has_it(
    vec![serde_json::Value::Null, serde_json::Value::Null],
    SvmFinality::Finalized,
    vec![inner_instruction_extractor()],
    Verdict::TransactionNotFound,
)]
#[case::null_response_is_a_settled_transaction_not_found_verdict(
    vec![serde_json::Value::Null],
    SvmFinality::Confirmed,
    vec![inner_instruction_extractor()],
    Verdict::TransactionNotFound,
)]
#[case::failed_transaction(
    vec![patched(
        confirmed_tx(),
        "/meta/err",
        json!({ "InstructionError": [0, { "Custom": 6000 }] }),
    )],
    SvmFinality::Confirmed,
    vec![inner_instruction_extractor()],
    Verdict::TransactionFailed,
)]
#[case::no_inner_instruction_entry_for_top_level_instruction(
    vec![confirmed_tx()],
    SvmFinality::Confirmed,
    vec![SvmExtractor::InnerInstruction {
        instruction_index: 0,
        inner_instruction_index: 0,
    }],
    Verdict::LogIndexOutOfBounds,
)]
#[case::inner_index_beyond_entry(
    vec![confirmed_tx()],
    SvmFinality::Confirmed,
    vec![SvmExtractor::InnerInstruction {
        instruction_index: 1,
        inner_instruction_index: 99,
    }],
    Verdict::LogIndexOutOfBounds,
)]
#[case::empty_inner_instruction_list_is_the_chains_own_answer(
    vec![patched(confirmed_tx(), "/meta/innerInstructions", json!([]))],
    SvmFinality::Confirmed,
    vec![inner_instruction_extractor()],
    Verdict::LogIndexOutOfBounds,
)]
#[case::account_not_found_for_null_account_value(
    vec![confirmed_tx(), json!({ "context": { "slot": TX_SLOT }, "value": null })],
    SvmFinality::Confirmed,
    vec![account_state_extractor()],
    Verdict::AccountNotFound,
)]
#[tokio::test]
async fn extract__should_return_the_expected_verdict(
    #[case] responses: Vec<serde_json::Value>,
    #[case] finality: SvmFinality,
    #[case] extractors: Vec<SvmExtractor>,
    #[case] expected: Verdict<SvmExtractedValue>,
) {
    // When
    let response = extract_from(responses, finality, extractors).await;

    // Then
    assert_eq!(response.unwrap(), expected);
}

// Transient, so the fan-out drops the provider instead of signing an absence or a stale answer
#[rstest]
#[case::null_inner_instructions_means_not_recorded_unlike_the_empty_list(
    vec![patched(confirmed_tx(), "/meta/innerInstructions", serde_json::Value::Null)],
    vec![inner_instruction_extractor()],
)]
#[case::missing_transaction_meta(
    vec![patched(confirmed_tx(), "/meta", serde_json::Value::Null)],
    vec![inner_instruction_extractor()],
)]
#[case::account_read_answered_before_the_transaction_slot_from_a_lagging_backend(
    vec![confirmed_tx(), account_info_at_slot(b"stale", TX_SLOT - 1)],
    vec![account_state_extractor()],
)]
#[tokio::test]
async fn extract__should_report_a_transient_provider_failure(
    #[case] responses: Vec<serde_json::Value>,
    #[case] extractors: Vec<SvmExtractor>,
) {
    // When
    let error = extract_from(responses, SvmFinality::Confirmed, extractors)
        .await
        .unwrap_err();

    // Then
    assert_matches!(error, ForeignChainInspectionError::RpcRequestFailed(_));
    assert!(error.is_transient());
    assert_eq!(error.provider_failure(), Some(ProviderFailure::Unreachable));
}

#[tokio::test]
async fn extract__should_not_read_a_failed_finality_recheck_as_transaction_not_found() {
    // Given — null at `finalized`, and the `confirmed` re-read fails outright.
    let call_count = AtomicUsize::new(0);
    let mock_client = FixedResponseRpcClient::new(move || {
        if call_count.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(serde_json::Value::Null)
        } else {
            Err(RpcClientError::RequestTimeout)
        }
    });
    let inspector = SolanaInspector::new(mock_client);

    // When
    let error = inspector
        .extract(
            tx_id(),
            SvmFinality::Finalized,
            vec![inner_instruction_extractor()],
        )
        .await
        .unwrap_err();

    // Then — the provider's own failure must not stand in for the chain's verdict.
    assert_matches!(error, ForeignChainInspectionError::Timeout);
    assert!(error.is_transient());
}

#[tokio::test]
async fn extract__should_reject_response_with_mismatched_signature() {
    // Given — the provider returns a different transaction than queried.
    let tx = patched(
        confirmed_tx(),
        "/transaction/signatures",
        json!([bs58::encode([8; 64]).into_string()]),
    );

    // When
    let response = extract_from(
        vec![tx],
        SvmFinality::Confirmed,
        vec![inner_instruction_extractor()],
    )
    .await;

    // Then
    assert_matches!(
        response,
        Err(ForeignChainInspectionError::InconsistentRpcResponse { .. })
    );
}

#[tokio::test]
async fn extract__should_report_absent_transaction_history_as_a_provider_failure() {
    // Given — a node started without `--enable-rpc-transaction-history` (the default) answers
    // `getTransaction` with code -32011.
    let mock_client = FixedResponseRpcClient::new(|| {
        Err(RpcClientError::Call(jsonrpsee::types::ErrorObject::owned(
            -32011,
            "Transaction history is not available from this node",
            None::<()>,
        )))
    });
    let inspector = SolanaInspector::new(mock_client);

    // When
    let response = inspector
        .extract(
            tx_id(),
            SvmFinality::Confirmed,
            vec![inner_instruction_extractor()],
        )
        .await;

    // Then — a capability gap, not the deterministic refusal the shared classifier would read
    // any unrecognized JSON-RPC code as.
    let error = response.unwrap_err();
    assert_matches!(error, ForeignChainInspectionError::RpcRequestFailed(_));
    assert!(error.is_transient());
}

#[rstest]
#[case::out_of_bounds_account_index(
    vec![patched(
        confirmed_tx(),
        "/meta/innerInstructions/0/instructions/0/accounts",
        json!([99]),
    )],
    vec![inner_instruction_extractor()],
)]
#[case::account_response_omitting_value_instead_of_answering_null(
    vec![confirmed_tx(), json!({ "context": { "slot": TX_SLOT } })],
    vec![account_state_extractor()],
)]
#[case::account_data_in_wrong_encoding(
    vec![
        confirmed_tx(),
        patched(account_info(&[1, 2, 3]), "/value/data", json!(["3Bxs4NN8M2Yn4TLb", "base58"])),
    ],
    vec![account_state_extractor()],
)]
#[tokio::test]
async fn extract__should_reject_the_response_as_malformed(
    #[case] responses: Vec<serde_json::Value>,
    #[case] extractors: Vec<SvmExtractor>,
) {
    // When
    let error = extract_from(responses, SvmFinality::Confirmed, extractors)
        .await
        .unwrap_err();

    // Then
    assert_matches!(error, ForeignChainInspectionError::MalformedRpcResponse(_));
    assert_eq!(error.provider_failure(), Some(ProviderFailure::Malformed));
}

#[tokio::test]
async fn extract__should_reject_oversized_account_list_before_resolving_it() {
    // Given — index 99 is out of bounds, so resolve-then-cap would answer "index out of
    // bounds"; the count in the message proves the cap fired before resolving.
    let tx = patched(
        confirmed_tx(),
        "/meta/innerInstructions/0/instructions/0/accounts",
        json!(vec![99u8; 300]),
    );

    // When
    let response = extract_from(
        vec![tx],
        SvmFinality::Confirmed,
        vec![inner_instruction_extractor()],
    )
    .await;

    // Then
    assert_matches!(
        response,
        Err(ForeignChainInspectionError::MalformedRpcResponse(message)) if message.contains("lists 300 accounts")
    );
}

#[tokio::test]
async fn network_fingerprint__should_report_the_genesis_hash() {
    // Given — Solana mainnet's genesis hash.
    let genesis_hash = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
    let mock_client = common::mock_client_from_fixed_response(genesis_hash.to_string());
    let inspector = SolanaInspector::new(mock_client);

    // When
    let fingerprint = inspector.network_fingerprint().await.unwrap();

    // Then
    assert_eq!(fingerprint.to_string(), genesis_hash);
}

/// Returns RPC answers in call order for an inspection that runs `both_extractors`.
fn answers_to_a_successful_inspection() -> Vec<serde_json::Value> {
    vec![confirmed_tx(), account_info(b"bridge message")]
}

fn both_extractors() -> Vec<SvmExtractor> {
    vec![inner_instruction_extractor(), account_state_extractor()]
}

fn extract_from_bodies(
    bodies: Vec<Vec<u8>>,
    finality: SvmFinality,
    extractors: Vec<SvmExtractor>,
) -> Result<Verdict<SvmExtractedValue>, ForeignChainInspectionError> {
    let inspector = SolanaInspector::new(provider_answers::mock_client_from_raw_bodies(bodies));
    provider_answers::block_on(inspector.extract(tx_id(), finality, extractors))
}

fn any_slot() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        Just(TX_SLOT),
        Just(u64::MAX),
        arbitrary::any::<u64>()
    ]
}

fn any_account_key() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => arbitrary::any::<[u8; 32]>().prop_map(|bytes| bs58::encode(bytes).into_string()),
        1 => "[1-9A-HJ-NP-Za-km-z]{0,50}",
        1 => arbitrary::any::<String>(),
    ]
}

/// Keeps most indices within a short account list so resolution continues past the first index.
fn any_account_index() -> impl Strategy<Value = u8> {
    prop_oneof![3 => 0u8..8, 1 => arbitrary::any::<u8>()]
}

fn any_compiled_instruction() -> impl Strategy<Value = serde_json::Value> {
    (
        any_account_index(),
        prop_oneof![
            prop::collection::vec(any_account_index(), 0..8),
            prop::collection::vec(any_account_index(), 250..300),
        ],
        prop_oneof!["[1-9A-HJ-NP-Za-km-z]{0,64}", arbitrary::any::<String>()],
    )
        .prop_map(|(program_id_index, accounts, data)| {
            json!({ "programIdIndex": program_id_index, "accounts": accounts, "data": data })
        })
}

/// Replaces the slot, account lists and inner instructions in `confirmed_tx` with values that have
/// hostile ranges, lengths and encodings. Keeps each field's type.
fn any_well_formed_transaction() -> impl Strategy<Value = serde_json::Value> {
    let entry = (
        prop_oneof![3 => 0u8..3, 1 => arbitrary::any::<u8>()],
        prop::collection::vec(any_compiled_instruction(), 0..4),
    )
        .prop_map(|(index, instructions)| json!({ "index": index, "instructions": instructions }));
    let loaded_addresses = prop::option::of(
        (
            prop::collection::vec(any_account_key(), 0..4),
            prop::collection::vec(any_account_key(), 0..4),
        )
            .prop_map(|(writable, readonly)| json!({ "writable": writable, "readonly": readonly })),
    );
    (
        any_slot(),
        prop::collection::vec(any_account_key(), 0..6),
        prop::collection::vec(entry, 0..4),
        loaded_addresses,
    )
        .prop_map(|(slot, account_keys, entries, loaded_addresses)| {
            let tx = patched(confirmed_tx(), "/slot", json!(slot));
            let tx = patched(tx, "/transaction/message/accountKeys", json!(account_keys));
            let tx = patched(tx, "/meta/innerInstructions", json!(entries));
            patched(tx, "/meta/loadedAddresses", json!(loaded_addresses))
        })
}

fn any_well_formed_account_info() -> impl Strategy<Value = serde_json::Value> {
    (
        any_slot(),
        any_account_key(),
        arbitrary::any::<Vec<u8>>(),
        prop::option::weighted(0.25, arbitrary::any::<String>()),
        prop::option::weighted(0.25, arbitrary::any::<String>()),
    )
        .prop_map(|(slot, owner, data, payload, encoding)| {
            let info = account_info_at_slot(&data, slot);
            let info = patched(info, "/value/owner", json!(owner));
            let info = match payload {
                Some(payload) => patched(info, "/value/data/0", json!(payload)),
                None => info,
            };
            match encoding {
                Some(encoding) => patched(info, "/value/data/1", json!(encoding)),
                None => info,
            }
        })
}

fn any_extractors() -> impl Strategy<Value = Vec<SvmExtractor>> {
    let index = || prop_oneof![3 => 0usize..3, 1 => Just(usize::MAX)];
    prop::collection::vec(
        prop_oneof![
            (index(), index()).prop_map(|(instruction_index, inner_instruction_index)| {
                SvmExtractor::InnerInstruction {
                    instruction_index,
                    inner_instruction_index,
                }
            }),
            (0u8..3).prop_map(|byte| SvmExtractor::AccountState {
                pubkey: SvmAddress([byte; 32]),
            }),
        ],
        1..4,
    )
}

fn any_finality() -> impl Strategy<Value = SvmFinality> {
    prop_oneof![Just(SvmFinality::Confirmed), Just(SvmFinality::Finalized)]
}

#[test]
fn answers_to_a_successful_inspection__should_extract_every_value() {
    // Given
    let bodies = answers_to_a_successful_inspection()
        .iter()
        .map(|answer| serde_json::to_vec(answer).unwrap())
        .collect();

    // When
    let result = extract_from_bodies(bodies, SvmFinality::Confirmed, both_extractors());

    // Then
    assert_eq!(
        result.unwrap(),
        Verdict::Extracted(vec![
            resolved_inner_instruction(),
            account_state(b"bridge message"),
        ])
    );
}

proptest! {
    #[test]
    fn extract__should_reject_a_malformed_answer(
        bodies in provider_answers::with_one_malformed(answers_to_a_successful_inspection()),
    ) {
        // When
        let result = extract_from_bodies(bodies, SvmFinality::Confirmed, both_extractors());

        // Then
        assert_matches!(result, Err(ForeignChainInspectionError::MalformedRpcResponse(_)));
    }

    #[test]
    fn extract__should_not_panic_on_any_answer(
        bodies in prop_oneof![
            provider_answers::with_one_mutated(answers_to_a_successful_inspection()),
            prop::collection::vec(provider_answers::any_body(), 1..=3),
        ],
        finality in any_finality(),
    ) {
        // When
        let _ = extract_from_bodies(bodies, finality, both_extractors());
    }

    #[test]
    fn extract__should_not_panic_on_hostile_values_in_a_well_formed_answer(
        transaction in any_well_formed_transaction(),
        account_infos in prop::collection::vec(any_well_formed_account_info(), 3),
        finality in any_finality(),
        extractors in any_extractors(),
    ) {
        // Given
        let bodies = [vec![transaction], account_infos]
            .concat()
            .iter()
            .map(|answer| serde_json::to_vec(answer).unwrap())
            .collect();

        // When
        let _ = extract_from_bodies(bodies, finality, extractors);
    }

    #[test]
    fn network_fingerprint__should_accept_any_text(text in arbitrary::any::<String>()) {
        // Given
        let body = serde_json::to_vec(&text).unwrap();
        let inspector =
            SolanaInspector::new(provider_answers::mock_client_from_raw_bodies(vec![body]));

        // When
        let fingerprint = provider_answers::block_on(inspector.network_fingerprint());

        // Then
        assert_eq!(fingerprint.unwrap(), inspector.canonical_fingerprint(&text));
    }

    #[test]
    fn network_fingerprint__should_reject_a_malformed_answer(
        bodies in provider_answers::with_one_malformed(vec![json!(SOLANA_MAINNET_GENESIS_HASH)]),
    ) {
        // Given
        let inspector =
            SolanaInspector::new(provider_answers::mock_client_from_raw_bodies(bodies));

        // When
        let fingerprint = provider_answers::block_on(inspector.network_fingerprint());

        // Then
        assert_matches!(fingerprint, Err(ForeignChainInspectionError::MalformedRpcResponse(_)));
    }
}
