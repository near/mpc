#![allow(non_snake_case)]

pub mod common;

use crate::common::provider_answers;

use foreign_chain_inspector::Verdict;
use foreign_chain_inspector::{
    ForeignChainInspectionError, ForeignChainInspector, NetworkFingerprint,
    NetworkFingerprintInspector,
    sui::{
        MAINNET_GENESIS_CHECKPOINT_DIGEST, SuiExtractedValue, SuiTransactionDigest,
        inspector::{SuiExtractor, SuiFinality, SuiInspector},
    },
};
use foreign_chain_rpc_interfaces::sui::proto::{
    Bcs, Event, ExecutedTransaction, ExecutionStatus, GetCheckpointResponse,
    GetServiceInfoResponse, GetTransactionResponse, TransactionEffects, TransactionEvents,
};
use foreign_chain_rpc_interfaces::sui::{Status, SuiRpcClient};
use near_mpc_contract_interface::types::{SuiAddress, SuiEvent};
use proptest::arbitrary;
use proptest::prelude::*;
use rstest::rstest;
use std::assert_matches;

const EVENT_BCS_BYTES: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
const STAKING_REQUEST_EVENT_TYPE: &str = "0x3::validator::StakingRequestEvent";

struct MockSuiClient {
    response: Option<Result<GetTransactionResponse, Status>>,
    service_info: Option<Result<GetServiceInfoResponse, Status>>,
}

impl MockSuiClient {
    fn answering(response: GetTransactionResponse) -> Self {
        Self {
            response: Some(Ok(response)),
            service_info: None,
        }
    }

    fn transaction(tx: ExecutedTransaction) -> Self {
        Self::answering(GetTransactionResponse::default().with_transaction(tx))
    }

    fn status(status: Status) -> Self {
        Self {
            response: Some(Err(status.clone())),
            service_info: Some(Err(status)),
        }
    }

    fn serving(service_info: GetServiceInfoResponse) -> Self {
        Self {
            response: None,
            service_info: Some(Ok(service_info)),
        }
    }
}

impl SuiRpcClient for MockSuiClient {
    async fn get_transaction(&self, _digest: &str) -> Result<GetTransactionResponse, Status> {
        self.response
            .clone()
            .expect("test did not arm get_transaction")
    }

    async fn get_service_info(&self) -> Result<GetServiceInfoResponse, Status> {
        self.service_info
            .clone()
            .expect("test did not arm get_service_info")
    }

    async fn get_checkpoint(&self, _sequence_number: u64) -> Result<GetCheckpointResponse, Status> {
        unimplemented!("get_checkpoint() not used by the inspector")
    }
}

fn tx_id() -> SuiTransactionDigest {
    SuiTransactionDigest::from([0xab; 32])
}

fn tx_digest_base58() -> String {
    bs58::encode([0xab; 32]).into_string()
}

fn framework_event() -> Event {
    Event::default()
        .with_package_id("0x0000000000000000000000000000000000000000000000000000000000000003")
        .with_module("sui_system")
        .with_sender("0x0000000000000000000000000000000000000000000000000000000000000000")
        // Short-form framework address: the inspector must normalize it to the long form.
        .with_event_type("0x3::validator_set::ValidatorEpochInfoEventV2")
        .with_contents(
            Bcs::default()
                .with_name("0x3::validator_set::ValidatorEpochInfoEventV2")
                .with_value(EVENT_BCS_BYTES.to_vec()),
        )
}

fn checkpointed_tx(events: Vec<Event>) -> ExecutedTransaction {
    ExecutedTransaction::default()
        .with_digest(tx_digest_base58())
        .with_effects(
            TransactionEffects::default()
                .with_status(ExecutionStatus::default().with_success(true)),
        )
        .with_events(TransactionEvents::default().with_events(events))
        .with_checkpoint(296_112_296u64)
}

fn expected_event() -> SuiEvent {
    let mut package_id = [0u8; 32];
    package_id[31] = 0x03;
    SuiEvent {
        package_id: SuiAddress(package_id),
        transaction_module: "sui_system".to_string(),
        sender: SuiAddress([0u8; 32]),
        type_tag: format!(
            "0x{}3::validator_set::ValidatorEpochInfoEventV2",
            "0".repeat(63)
        ),
        bcs: EVENT_BCS_BYTES.to_vec(),
    }
}

fn checkpointed_tx_with(modify: impl FnOnce(&mut ExecutedTransaction)) -> ExecutedTransaction {
    let mut tx = checkpointed_tx(vec![]);
    modify(&mut tx);
    tx
}

fn framework_event_without_contents() -> Event {
    let mut event = framework_event();
    event.contents = None;
    event
}

async fn extract_from(
    client: MockSuiClient,
    extractors: Vec<SuiExtractor>,
) -> Result<Verdict<SuiExtractedValue>, ForeignChainInspectionError> {
    SuiInspector::new(client)
        .extract(tx_id(), SuiFinality::Checkpointed, extractors)
        .await
}

#[tokio::test]
async fn extract__should_return_not_finalized_when_checkpoint_is_missing() {
    // Given — executed but not yet included in a certified checkpoint.
    let tx = checkpointed_tx_with(|tx| tx.checkpoint = None);

    // When
    let response = extract_from(MockSuiClient::transaction(tx), vec![]).await;

    // Then: transient, worth retrying once the transaction is checkpointed.
    assert_matches!(response, Err(ForeignChainInspectionError::NotFinalized));
    assert!(response.unwrap_err().is_transient());
}

#[rstest]
#[case::normalized_event_with_padded_type_tag_address_and_raw_bcs_bytes(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event()])),
    vec![SuiExtractor::Event { event_index: 0 }],
    Verdict::Extracted(vec![SuiExtractedValue::Event(expected_event())]),
)]
#[case::event_without_optional_contents_type_name(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event().with_contents(
        Bcs::default().with_value(EVENT_BCS_BYTES.to_vec()),
    )])),
    vec![SuiExtractor::Event { event_index: 0 }],
    Verdict::Extracted(vec![SuiExtractedValue::Event(expected_event())]),
)]
#[case::contents_type_long_form_address_reconciled_with_short_form_event_type(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event().with_contents(
        Bcs::default()
            .with_name(format!(
                "0x{}3::validator_set::ValidatorEpochInfoEventV2",
                "0".repeat(63)
            ))
            .with_value(EVENT_BCS_BYTES.to_vec()),
    )])),
    vec![SuiExtractor::Event { event_index: 0 }],
    Verdict::Extracted(vec![SuiExtractedValue::Event(expected_event())]),
)]
#[case::event_at_the_requested_index(
    MockSuiClient::transaction(checkpointed_tx(vec![
        framework_event(),
        framework_event()
            .with_event_type(STAKING_REQUEST_EVENT_TYPE)
            .with_contents(
                Bcs::default()
                    .with_name(STAKING_REQUEST_EVENT_TYPE)
                    .with_value(EVENT_BCS_BYTES.to_vec()),
            ),
    ])),
    vec![SuiExtractor::Event { event_index: 1 }],
    Verdict::Extracted(vec![SuiExtractedValue::Event(SuiEvent {
        type_tag: format!("0x{}3::validator::StakingRequestEvent", "0".repeat(63)),
        ..expected_event()
    })]),
)]
#[case::transaction_failed_when_execution_failed(
    MockSuiClient::transaction(checkpointed_tx_with(|tx| {
        tx.effects = Some(
            TransactionEffects::default()
                .with_status(ExecutionStatus::default().with_success(false)),
        );
    })),
    vec![],
    Verdict::TransactionFailed,
)]
#[case::transaction_not_found_for_unknown_or_pruned_digest(
    MockSuiClient::status(Status::not_found(
        "Transaction 88XKXHJRmGzkfwJa8PhoeDkqt4kxz8AEsB1UTzAbtd29 not found",
    )),
    vec![],
    Verdict::TransactionNotFound,
)]
#[case::no_extractors_requested(
    MockSuiClient::transaction(checkpointed_tx(vec![])),
    vec![],
    Verdict::Extracted(vec![]),
)]
#[case::out_of_bounds_for_an_absent_event_index(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event()])),
    vec![SuiExtractor::Event { event_index: 5 }],
    Verdict::LogIndexOutOfBounds,
)]
#[tokio::test]
async fn extract__should_return_the_expected_verdict(
    #[case] client: MockSuiClient,
    #[case] extractors: Vec<SuiExtractor>,
    #[case] expected: Verdict<SuiExtractedValue>,
) {
    // When
    let response = extract_from(client, extractors).await;

    // Then
    assert_eq!(response.unwrap(), expected);
}

#[rstest]
#[case::missing_execution_status_requested_via_the_read_mask(
    MockSuiClient::transaction(checkpointed_tx_with(|tx| tx.effects = None)),
    vec![],
)]
#[case::status_without_success_flag_which_real_servers_always_populate(
    MockSuiClient::transaction(checkpointed_tx_with(|tx| {
        tx.effects = Some(TransactionEffects::default().with_status(ExecutionStatus::default()));
    })),
    vec![],
)]
#[case::missing_transaction_section(
    MockSuiClient::answering(GetTransactionResponse::default()),
    vec![],
)]
#[case::event_missing_bcs_contents(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event_without_contents()])),
    vec![SuiExtractor::Event { event_index: 0 }],
)]
#[case::event_whose_contents_type_disagrees_with_the_event_type(
    MockSuiClient::transaction(checkpointed_tx(vec![framework_event().with_contents(
        Bcs::default()
            .with_name(STAKING_REQUEST_EVENT_TYPE)
            .with_value(EVENT_BCS_BYTES.to_vec()),
    )])),
    vec![SuiExtractor::Event { event_index: 0 }],
)]
#[tokio::test]
async fn extract__should_reject_the_response_as_malformed(
    #[case] client: MockSuiClient,
    #[case] extractors: Vec<SuiExtractor>,
) {
    // When
    let error = extract_from(client, extractors).await.unwrap_err();

    // Then
    assert_matches!(error, ForeignChainInspectionError::MalformedRpcResponse(_));
    assert!(!error.is_transient());
}

#[tokio::test]
async fn extract__should_propagate_unavailable_provider_as_transient() {
    // Given — the status a lazy tonic channel yields when the endpoint is unreachable.
    let client = MockSuiClient::status(Status::unavailable(
        "error trying to connect: connection refused",
    ));

    // When
    let response = extract_from(client, vec![]).await;

    // Then
    assert_matches!(
        response,
        Err(ForeignChainInspectionError::RpcRequestFailed(_))
    );
    assert!(response.unwrap_err().is_transient());
}

#[tokio::test]
async fn extract__should_reject_response_with_mismatched_digest() {
    // Given — the backend echoes a different transaction than queried.
    let tx = checkpointed_tx_with(|tx| tx.digest = Some(bs58::encode([0xcd; 32]).into_string()));

    // When
    let response = extract_from(MockSuiClient::transaction(tx), vec![]).await;

    // Then
    assert_matches!(
        response,
        Err(ForeignChainInspectionError::InconsistentRpcResponse { .. })
    );
}

#[tokio::test]
async fn network_fingerprint__should_return_the_chain_id_the_service_reports() {
    // Given
    let client = MockSuiClient::serving(
        GetServiceInfoResponse::default().with_chain_id(MAINNET_GENESIS_CHECKPOINT_DIGEST),
    );
    let inspector = SuiInspector::new(client);

    // When
    let fingerprint = inspector
        .network_fingerprint()
        .await
        .expect("network_fingerprint should succeed");

    // Then
    assert_eq!(fingerprint.to_string(), MAINNET_GENESIS_CHECKPOINT_DIGEST);
}

#[tokio::test]
async fn network_fingerprint__should_report_service_info_without_a_chain_id_as_malformed() {
    // Given
    let client = MockSuiClient::serving(GetServiceInfoResponse::default());
    let inspector = SuiInspector::new(client);

    // When
    let fingerprint = inspector.network_fingerprint().await;

    // Then
    assert_matches!(
        fingerprint,
        Err(ForeignChainInspectionError::MalformedRpcResponse(_))
    );
}

/// A missing method is a refusal, not a missing transaction.
#[tokio::test]
async fn network_fingerprint__should_report_a_not_found_service_as_rejected() {
    // Given
    let inspector = SuiInspector::new(MockSuiClient::status(Status::not_found("no such service")));

    // When
    let fingerprint = inspector.network_fingerprint().await;

    // Then
    assert_matches!(
        fingerprint,
        Err(ForeignChainInspectionError::RpcRequestRejected(_))
    );
}

fn any_sui_address() -> impl Strategy<Value = String> {
    prop_oneof!["0x[0-9a-fA-F]{0,70}", arbitrary::any::<String>()]
}

/// Builds Move type tags with generic arguments nested a few levels deep. Uses addresses of
/// arbitrary length, so some tags are invalid.
fn any_move_type_tag() -> impl Strategy<Value = String> {
    let struct_head = "0x[0-9a-fA-F]{0,66}::[a-zA-Z_][a-zA-Z0-9_]{0,8}::[a-zA-Z_][a-zA-Z0-9_]{0,8}";
    let leaf = prop_oneof![
        prop::sample::select(vec!["u8", "u64", "u256", "bool", "address", "signer"])
            .prop_map(String::from),
        struct_head,
    ];
    leaf.prop_recursive(3, 16, 3, move |inner| {
        prop_oneof![
            (struct_head, prop::collection::vec(inner.clone(), 0..3))
                .prop_map(|(head, arguments)| format!("{head}<{}>", arguments.join(", "))),
            inner.prop_map(|argument| format!("vector<{argument}>")),
        ]
    })
}

fn any_type_tag_text() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(STAKING_REQUEST_EVENT_TYPE.to_string()),
        any_move_type_tag(),
        arbitrary::any::<String>(),
    ]
}

fn any_event() -> impl Strategy<Value = Event> {
    let contents = (
        prop::option::of(any_type_tag_text()),
        prop::option::weighted(0.9, arbitrary::any::<Vec<u8>>()),
    )
        .prop_map(|(name, value)| {
            let mut contents = Bcs::default();
            contents.name = name;
            contents.value = value.map(Into::into);
            contents
        });
    (
        prop::option::weighted(0.9, any_sui_address()),
        prop::option::weighted(0.9, arbitrary::any::<String>()),
        prop::option::weighted(0.9, any_sui_address()),
        prop::option::weighted(0.9, any_type_tag_text()),
        prop::option::weighted(0.9, contents),
    )
        .prop_map(|(package_id, module, sender, event_type, contents)| {
            let mut event = Event::default();
            event.package_id = package_id;
            event.module = module;
            event.sender = sender;
            event.event_type = event_type;
            event.contents = contents;
            event
        })
}

fn any_digest() -> impl Strategy<Value = String> {
    prop_oneof![
        12 => Just(tx_digest_base58()),
        1 => "[1-9A-HJ-NP-Za-km-z]{0,50}",
        1 => arbitrary::any::<String>(),
    ]
}

/// Usually builds a successful checkpointed transaction with the requested digest, so most
/// answers reach the event checks.
fn any_transaction() -> impl Strategy<Value = ExecutedTransaction> {
    let success = prop_oneof![18 => Just(Some(true)), 1 => Just(Some(false)), 1 => Just(None)];
    let status = prop::option::weighted(0.97, success);
    let effects = prop::option::weighted(0.97, status);
    let events = prop::option::weighted(0.97, prop::collection::vec(any_event(), 0..4));
    (
        prop::option::weighted(0.97, any_digest()),
        prop::option::weighted(0.97, arbitrary::any::<u64>()),
        effects,
        events,
    )
        .prop_map(|(digest, checkpoint, effects, events)| {
            let mut tx = ExecutedTransaction::default();
            tx.digest = digest;
            tx.checkpoint = checkpoint;
            tx.effects = effects.map(|status| {
                let mut effects = TransactionEffects::default();
                effects.status = status.map(|success| {
                    let mut status = ExecutionStatus::default();
                    status.success = success;
                    status
                });
                effects
            });
            tx.events = events.map(|events| TransactionEvents::default().with_events(events));
            tx
        })
}

fn any_transaction_response() -> impl Strategy<Value = GetTransactionResponse> {
    prop::option::weighted(0.97, any_transaction()).prop_map(|transaction| {
        let mut response = GetTransactionResponse::default();
        response.transaction = transaction;
        response
    })
}

fn any_extractors() -> impl Strategy<Value = Vec<SuiExtractor>> {
    let event_index = prop_oneof![9 => 0usize..2, 1 => arbitrary::any::<usize>()];
    prop::collection::vec(
        event_index.prop_map(|event_index| SuiExtractor::Event { event_index }),
        0..4,
    )
}

fn not_a_type_tag() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("0x3::validator_set".to_string()),
        Just("0x3::validator_set::ValidatorEpochInfoEventV2<".to_string()),
        "[!@#$%^&*()]{1,8}",
    ]
}

fn not_a_sui_address() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("0x".to_string()),
        "0x[0-9a-f]{65,80}",
        "0x[0-9a-f]{0,31}[g-z][0-9a-f]{0,31}",
    ]
}

/// Leaves out base58 text that decodes to fewer than 32 bytes, because the digest parser pads it
/// with zeros and reads it as a different digest.
fn not_a_digest() -> impl Strategy<Value = String> {
    prop_oneof![
        "[1-9A-HJ-NP-Za-km-z]{0,20}[0OIl][1-9A-HJ-NP-Za-km-z]{0,20}",
        prop::collection::vec(arbitrary::any::<u8>(), 33..40)
            .prop_map(|bytes| bs58::encode(bytes).into_string()),
    ]
}

/// Each variant breaks the answer to `checkpointed_tx` with `framework_event` by removing or
/// invalidating one field the inspector needs.
#[derive(Debug, Clone)]
enum Breakage {
    NoTransaction,
    NoDigest,
    Digest(String),
    NoEffects,
    NoStatus,
    NoSuccessFlag,
    NoPackageId,
    PackageId(String),
    NoSender,
    Sender(String),
    NoModule,
    NoEventType,
    EventType(String),
    NoContents,
    ContentsName(String),
    NoContentsValue,
}

impl Breakage {
    fn apply(self) -> GetTransactionResponse {
        let mut event = framework_event();
        let mut tx = checkpointed_tx(vec![]);
        match self {
            Self::NoTransaction => return GetTransactionResponse::default(),
            Self::NoDigest => tx.digest = None,
            Self::Digest(digest) => tx.digest = Some(digest),
            Self::NoEffects => tx.effects = None,
            Self::NoStatus => tx.effects = Some(TransactionEffects::default()),
            Self::NoSuccessFlag => {
                tx.effects =
                    Some(TransactionEffects::default().with_status(ExecutionStatus::default()));
            }
            Self::NoPackageId => event.package_id = None,
            Self::PackageId(package_id) => event.package_id = Some(package_id),
            Self::NoSender => event.sender = None,
            Self::Sender(sender) => event.sender = Some(sender),
            Self::NoModule => event.module = None,
            Self::NoEventType => event.event_type = None,
            Self::EventType(event_type) => event.event_type = Some(event_type),
            Self::NoContents => event.contents = None,
            Self::ContentsName(name) => event.contents.as_mut().unwrap().name = Some(name),
            Self::NoContentsValue => event.contents.as_mut().unwrap().value = None,
        }
        tx.events = Some(TransactionEvents::default().with_events(vec![event]));
        GetTransactionResponse::default().with_transaction(tx)
    }
}

fn any_breakage() -> impl Strategy<Value = Breakage> {
    prop_oneof![
        Just(Breakage::NoTransaction),
        Just(Breakage::NoDigest),
        not_a_digest().prop_map(Breakage::Digest),
        Just(Breakage::NoEffects),
        Just(Breakage::NoStatus),
        Just(Breakage::NoSuccessFlag),
        Just(Breakage::NoPackageId),
        not_a_sui_address().prop_map(Breakage::PackageId),
        Just(Breakage::NoSender),
        not_a_sui_address().prop_map(Breakage::Sender),
        Just(Breakage::NoModule),
        Just(Breakage::NoEventType),
        not_a_type_tag().prop_map(Breakage::EventType),
        Just(Breakage::NoContents),
        prop_oneof![
            not_a_type_tag(),
            Just(STAKING_REQUEST_EVENT_TYPE.to_string()),
        ]
        .prop_map(Breakage::ContentsName),
        Just(Breakage::NoContentsValue),
    ]
}

proptest! {
    #[test]
    fn extract__should_reject_a_malformed_answer(breakage in any_breakage()) {
        // Given
        let client = MockSuiClient::answering(breakage.apply());

        // When
        let result = provider_answers::block_on(extract_from(
            client,
            vec![SuiExtractor::Event { event_index: 0 }],
        ));

        // Then
        assert_matches!(result, Err(ForeignChainInspectionError::MalformedRpcResponse(_)));
    }

    #[test]
    fn extract__should_not_panic_on_any_answer(
        response in any_transaction_response(),
        extractors in any_extractors(),
    ) {
        // When
        let _ = provider_answers::block_on(extract_from(
            MockSuiClient::answering(response),
            extractors,
        ));
    }

    #[test]
    fn network_fingerprint__should_report_any_chain_id_as_served(chain_id in arbitrary::any::<String>()) {
        // Given
        let inspector = SuiInspector::new(MockSuiClient::serving(
            GetServiceInfoResponse::default().with_chain_id(chain_id.clone()),
        ));

        // When
        let fingerprint = provider_answers::block_on(inspector.network_fingerprint());

        // Then
        assert_eq!(fingerprint.unwrap(), NetworkFingerprint::new(chain_id));
    }
}
