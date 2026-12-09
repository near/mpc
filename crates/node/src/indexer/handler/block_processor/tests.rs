use super::*;
use mpc_primitives::domain::DomainId;
use near_indexer_primitives::near_primitives::errors::{
    ActionError, ActionErrorKind, FunctionCallError, TxExecutionError,
};
use near_indexer_primitives::types::{Balance, Gas};
use near_indexer_primitives::views::{ExecutionMetadataView, ExecutionOutcomeView};
use near_mpc_contract_interface::call_args::{
    ReadRpcArgs, ReadRpcRespondArgs, RequestAppPrivateKeyArgs, SignArgs as SignCallArgs,
    VerifyForeignTransactionArgs,
};
use near_mpc_contract_interface::events::{
    EVENT_JSON_PREFIX, MPC_CONTRACT_EVENT_STANDARD, ReadRpcYieldCreated,
};
use near_mpc_contract_interface::method_names::{RESPOND_READ_RPC, RESPOND_VERIFY_FOREIGN_TX};
use near_mpc_contract_interface::types::{
    CKDAppPublicKey, CKDRequest, CKDRequestArgs, Ed25519PublicKey, EvmExtractedValue, EvmExtractor,
    EvmFinality, EvmRpcRequest, EvmTxId, ExtractedValue, ForeignChainRpcRequest,
    ForeignTxPayloadVersion, Hash256, K256AffinePoint, K256Scalar, K256Signature, Payload,
    PublicKey, ReadRpcOutcome, ReadRpcRequestArgs, SignRequestArgs, SignatureRequest,
    SignatureResponse, VerifyForeignTransactionRequest, VerifyForeignTransactionRequestArgs,
    YieldId,
};
use near_mpc_crypto_types::Bls12381G1PublicKey;
use rstest::rstest;
use serde::Serialize;
use serde_json::json;

const RECEIPT_ID: CryptoHash = CryptoHash([1; 32]);
const NEXT_RECEIPT_ID: CryptoHash = CryptoHash([2; 32]);
const CALLER: &str = "caller.near";
const SIGNER: &str = "user.near";
const MPC_CONTRACT: &str = "signer.near";
const DERIVATION_PATH: &str = "path";
const YIELD_ID: YieldId = YieldId([4; 32]);
const OTHER_YIELD_ID: YieldId = YieldId([5; 32]);
const READ_RPC_DOMAIN_ID: DomainId = DomainId(3);

#[rstest]
#[case::sign(sign_receipt(), indexed_sign_request())]
#[case::request_app_private_key(request_app_private_key_receipt(), indexed_ckd_request())]
#[case::verify_foreign_transaction(
    verify_foreign_transaction_receipt(),
    indexed_foreign_tx_request()
)]
fn try_index_request__should_index_a_valid_request(
    #[case] receipt: ReceiptView,
    #[case] expected: IndexedRequest,
) {
    // When
    let indexed = try_index_request(&receipt, &succeeded(), &mpc_contract_id());

    // Then
    assert_eq!(indexed, Some(expected));
}

#[rstest]
#[case::failed_call(sign_receipt(), panicked())]
#[case::wrong_executor(sign_receipt(), executed_by_another_contract())]
#[case::unparsable_sign_arguments(
    function_call_receipt(SIGN, json!({ "request": "not a request" })),
    succeeded()
)]
#[case::unparsable_ckd_arguments(
    function_call_receipt(REQUEST_APP_PRIVATE_KEY, json!({ "request": "not a request" })),
    succeeded()
)]
#[case::unparsable_foreign_tx_arguments(
    function_call_receipt(VERIFY_FOREIGN_TRANSACTION, json!({ "request": "not a request" })),
    succeeded()
)]
#[case::success_value(sign_receipt(), execution_outcome(MPC_CONTRACT, ExecutionStatusView::SuccessValue(vec![])))]
#[case::unknown_method(function_call_receipt("unknown_method", json!({})), succeeded())]
#[case::unparsable_read_rpc_arguments(
    function_call_receipt(READ_RPC, json!({ "request": "not a request" })),
    with_logs(succeeded(), vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)])
)]
#[case::read_rpc_event_from_another_contract(
    read_rpc_receipt(),
    with_logs(
        executed_by_another_contract(),
        vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)]
    )
)]
#[case::several_actions(
    receipt_with_actions(vec![read_rpc_function_call(), read_rpc_function_call()]),
    with_logs(succeeded(), vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)])
)]
#[case::read_rpc_event_from_another_method(
    function_call_receipt("unknown_method", ReadRpcArgs::new(read_rpc_request_args())),
    with_logs(succeeded(), vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)])
)]
#[case::two_function_calls(
    receipt_with_actions(vec![sign_function_call(), sign_function_call()]),
    succeeded()
)]
#[case::transfer_action(
    receipt_with_actions(vec![ActionView::Transfer { deposit: Balance::from_yoctonear(1) }]),
    succeeded()
)]
#[case::read_rpc_failed_with_event(
    read_rpc_receipt(),
    with_logs(panicked(), vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)])
)]
#[case::read_rpc_without_logs(read_rpc_receipt(), with_logs(succeeded(), vec![]))]
#[case::read_rpc_without_event(
    read_rpc_receipt(),
    with_logs(succeeded(), vec!["read_rpc: predecessor=caller.near".to_string()])
)]
#[case::read_rpc_two_events(
    read_rpc_receipt(),
    with_logs(
        succeeded(),
        vec![
            yield_created_log_line(ReadRpcYieldCreated::VERSION),
            yield_created_log_line(ReadRpcYieldCreated::VERSION),
        ]
    )
)]
#[case::read_rpc_other_event_version(
    read_rpc_receipt(),
    with_logs(succeeded(), vec![yield_created_log_line("1.0.1")])
)]
#[case::read_rpc_malformed_event(
    read_rpc_receipt(),
    with_logs(succeeded(), vec![format!("{EVENT_JSON_PREFIX}{{\"standard\":\"mpc\"")])
)]
fn try_index_request__should_index_nothing(
    #[case] receipt: ReceiptView,
    #[case] outcome: ExecutionOutcomeWithIdView,
) {
    // When
    let indexed = try_index_request(&receipt, &outcome, &mpc_contract_id());

    // Then
    assert_eq!(indexed, None);
}

#[test]
fn try_index_request__should_report_read_rpc_with_its_yield_id_and_domain() {
    // Given
    let outcome = with_logs(
        succeeded(),
        vec![
            "read_rpc: predecessor=caller.near".to_string(),
            yield_created_log_line(ReadRpcYieldCreated::VERSION),
        ],
    );

    // When
    let indexed = try_index_request(&read_rpc_receipt(), &outcome, &mpc_contract_id());

    // Then
    assert_eq!(
        indexed,
        Some(IndexedRequest::ReadRpc(ReadRpcRequestFromChain {
            read_rpc_id: VerifyForeignTxId::from(NEXT_RECEIPT_ID),
            receipt_id: RECEIPT_ID,
            yield_id: YIELD_ID,
            domain_id: READ_RPC_DOMAIN_ID,
            request: read_rpc_request_args(),
        }))
    );
}

#[test]
fn try_get_read_rpc_request__should_skip_a_failed_receipt_despite_its_event() {
    // Given
    let outcome = with_logs(
        panicked(),
        vec![yield_created_log_line(ReadRpcYieldCreated::VERSION)],
    );
    let args = serde_json::to_vec(&ReadRpcArgs::new(read_rpc_request_args()))
        .unwrap()
        .into();

    // When
    let request = read_rpc::try_get_read_rpc_request(&read_rpc_receipt(), &outcome, &args);

    // Then
    assert_eq!(request, None);
}

#[rstest]
#[case::single_call(
    respond_read_rpc_receipt(YIELD_ID),
    ExecutionStatusView::SuccessValue(vec![]),
    vec![YIELD_ID]
)]
#[case::success_receipt_id(
    respond_read_rpc_receipt(YIELD_ID),
    ExecutionStatusView::SuccessReceiptId(NEXT_RECEIPT_ID),
    vec![YIELD_ID]
)]
#[case::batch_with_another_call(
    receipt_with_actions(vec![sign_function_call(), respond_read_rpc_function_call(YIELD_ID)]),
    ExecutionStatusView::SuccessValue(vec![]),
    vec![YIELD_ID]
)]
#[case::batch_with_two_calls(
    receipt_with_actions(vec![
        respond_read_rpc_function_call(YIELD_ID),
        respond_read_rpc_function_call(OTHER_YIELD_ID),
    ]),
    ExecutionStatusView::SuccessValue(vec![]),
    vec![YIELD_ID, OTHER_YIELD_ID]
)]
#[case::batch_with_unparsable_call(
    receipt_with_actions(vec![
        function_call(RESPOND_READ_RPC, json!({ "yield_id": "not a yield id" })),
        respond_read_rpc_function_call(YIELD_ID),
    ]),
    ExecutionStatusView::SuccessValue(vec![]),
    vec![YIELD_ID]
)]
fn try_index_read_rpc_responses__should_report_yield_ids_for_successful_calls(
    #[case] receipt: ReceiptView,
    #[case] status: ExecutionStatusView,
    #[case] expected: Vec<YieldId>,
) {
    // Given
    let outcome = execution_outcome(MPC_CONTRACT, status);

    // When
    let yield_ids = read_rpc::try_index_read_rpc_responses(&receipt, &outcome, &mpc_contract_id());

    // Then
    assert_eq!(yield_ids, expected);
}

#[rstest]
#[case::failed_call(respond_read_rpc_receipt(YIELD_ID), panicked())]
#[case::another_contract(
    respond_read_rpc_receipt(YIELD_ID),
    execution_outcome("impostor.near", ExecutionStatusView::SuccessValue(vec![]))
)]
#[case::another_receiver(
    with_receiver(respond_read_rpc_receipt(YIELD_ID), "impostor.near"),
    execution_outcome(MPC_CONTRACT, ExecutionStatusView::SuccessValue(vec![]))
)]
#[case::another_method(
    function_call_receipt(RESPOND_VERIFY_FOREIGN_TX, respond_read_rpc_args(YIELD_ID)),
    execution_outcome(MPC_CONTRACT, ExecutionStatusView::SuccessValue(vec![]))
)]
#[case::unparsable_arguments(
    function_call_receipt(RESPOND_READ_RPC, json!({ "yield_id": "not a yield id" })),
    execution_outcome(MPC_CONTRACT, ExecutionStatusView::SuccessValue(vec![]))
)]
fn try_index_read_rpc_responses__should_report_nothing(
    #[case] receipt: ReceiptView,
    #[case] outcome: ExecutionOutcomeWithIdView,
) {
    // When
    let yield_ids = read_rpc::try_index_read_rpc_responses(&receipt, &outcome, &mpc_contract_id());

    // Then
    assert!(yield_ids.is_empty());
}

fn mpc_contract_id() -> AccountId {
    MPC_CONTRACT.parse().unwrap()
}

fn function_call_receipt(method_name: &str, args: impl Serialize) -> ReceiptView {
    receipt_with_actions(vec![function_call(method_name, args)])
}

fn receipt_with_actions(actions: Vec<ActionView>) -> ReceiptView {
    ReceiptView {
        predecessor_id: CALLER.parse().unwrap(),
        receiver_id: MPC_CONTRACT.parse().unwrap(),
        receipt_id: RECEIPT_ID,
        receipt: ReceiptEnumView::Action {
            signer_id: SIGNER.parse().unwrap(),
            signer_public_key: None,
            gas_price: Balance::from_yoctonear(0),
            output_data_receivers: vec![],
            input_data_ids: vec![],
            actions,
            is_promise_yield: false,
            refund_to: None,
            authorization_context: None,
            creation_protocol_version: None,
        },
        _priority: 0,
    }
}

fn with_receiver(mut receipt: ReceiptView, receiver_id: &str) -> ReceiptView {
    receipt.receiver_id = receiver_id.parse().unwrap();
    receipt
}

fn function_call(method_name: &str, args: impl Serialize) -> ActionView {
    ActionView::FunctionCall {
        method_name: method_name.to_string(),
        args: serde_json::to_vec(&args).unwrap().into(),
        gas: Gas::from_teragas(15),
        deposit: Balance::from_yoctonear(1),
    }
}

fn sign_receipt() -> ReceiptView {
    receipt_with_actions(vec![sign_function_call()])
}

fn sign_function_call() -> ActionView {
    function_call(
        SIGN,
        SignCallArgs::new(SignRequestArgs::new(
            DERIVATION_PATH.to_string(),
            payload(),
            DomainId::default(),
        )),
    )
}

fn indexed_sign_request() -> IndexedRequest {
    IndexedRequest::Signature(SignatureRequestFromChain {
        signature_id: SignatureId::from(NEXT_RECEIPT_ID),
        receipt_id: RECEIPT_ID,
        request: SignatureRequest::new(
            DomainId::default(),
            payload(),
            &CALLER.parse().unwrap(),
            DERIVATION_PATH,
        ),
    })
}

fn payload() -> Payload {
    Payload::from_legacy_ecdsa([3; 32])
}

fn request_app_private_key_receipt() -> ReceiptView {
    function_call_receipt(
        REQUEST_APP_PRIVATE_KEY,
        RequestAppPrivateKeyArgs::new(CKDRequestArgs {
            derivation_path: DERIVATION_PATH.to_string(),
            app_public_key: app_public_key(),
            domain_id: DomainId::default(),
        }),
    )
}

fn indexed_ckd_request() -> IndexedRequest {
    IndexedRequest::Ckd(CKDRequestFromChain {
        ckd_id: CKDId::from(NEXT_RECEIPT_ID),
        receipt_id: RECEIPT_ID,
        request: CKDRequest::new(
            app_public_key(),
            DomainId::default(),
            &CALLER.parse().unwrap(),
            DERIVATION_PATH,
        ),
    })
}

fn app_public_key() -> CKDAppPublicKey {
    CKDAppPublicKey::AppPublicKey(Bls12381G1PublicKey([5; 48]))
}

fn verify_foreign_transaction_receipt() -> ReceiptView {
    function_call_receipt(
        VERIFY_FOREIGN_TRANSACTION,
        VerifyForeignTransactionArgs::new(foreign_tx_request_args()),
    )
}

fn indexed_foreign_tx_request() -> IndexedRequest {
    IndexedRequest::VerifyForeignTx(VerifyForeignTxRequestFromChain {
        verify_foreign_tx_id: VerifyForeignTxId::from(NEXT_RECEIPT_ID),
        receipt_id: RECEIPT_ID,
        request: VerifyForeignTransactionRequest {
            request: ethereum_request(),
            domain_id: DomainId::default(),
            payload_version: ForeignTxPayloadVersion::V1,
            expected_payload_hash: None,
        },
    })
}

fn foreign_tx_request_args() -> VerifyForeignTransactionRequestArgs {
    VerifyForeignTransactionRequestArgs {
        request: ethereum_request(),
        domain_id: DomainId::default(),
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
    }
}

fn execution_outcome(executor_id: &str, status: ExecutionStatusView) -> ExecutionOutcomeWithIdView {
    ExecutionOutcomeWithIdView {
        proof: vec![],
        block_hash: CryptoHash::default(),
        id: RECEIPT_ID,
        outcome: ExecutionOutcomeView {
            logs: vec![],
            receipt_ids: vec![NEXT_RECEIPT_ID],
            gas_burnt: Gas::from_teragas(5),
            tokens_burnt: Balance::from_yoctonear(0),
            executor_id: executor_id.parse().unwrap(),
            status,
            metadata: ExecutionMetadataView::default(),
        },
    }
}

fn with_logs(
    mut outcome: ExecutionOutcomeWithIdView,
    logs: Vec<String>,
) -> ExecutionOutcomeWithIdView {
    outcome.outcome.logs = logs;
    outcome
}

fn succeeded() -> ExecutionOutcomeWithIdView {
    execution_outcome(
        MPC_CONTRACT,
        ExecutionStatusView::SuccessReceiptId(NEXT_RECEIPT_ID),
    )
}

fn executed_by_another_contract() -> ExecutionOutcomeWithIdView {
    execution_outcome(
        "impostor.near",
        ExecutionStatusView::SuccessReceiptId(NEXT_RECEIPT_ID),
    )
}

fn panicked() -> ExecutionOutcomeWithIdView {
    execution_outcome(
        MPC_CONTRACT,
        ExecutionStatusView::Failure(TxExecutionError::ActionError(ActionError {
            index: Some(0),
            kind: ActionErrorKind::FunctionCallError(FunctionCallError::ExecutionError(
                "Smart contract panicked".to_string(),
            )),
        })),
    )
}

fn ethereum_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
        tx_id: EvmTxId([7; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

fn read_rpc_request_args() -> ReadRpcRequestArgs {
    ReadRpcRequestArgs {
        request: ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
            tx_id: EvmTxId([0xab; 32]),
            extractors: [EvmExtractor::BlockHash].into(),
            finality: EvmFinality::Finalized,
        }),
        domain_public_key: PublicKey::Ed25519(Ed25519PublicKey::from([0x07; 32])),
        expected_values: vec![ExtractedValue::EvmExtractedValue(
            EvmExtractedValue::BlockHash(Hash256([0xef; 32])),
        )],
    }
}

fn read_rpc_receipt() -> ReceiptView {
    receipt_with_actions(vec![read_rpc_function_call()])
}

fn read_rpc_function_call() -> ActionView {
    function_call(READ_RPC, ReadRpcArgs::new(read_rpc_request_args()))
}

fn yield_created_log_line(version: &str) -> String {
    let event = json!({
        "standard": MPC_CONTRACT_EVENT_STANDARD,
        "version": version,
        "event": ReadRpcYieldCreated::EVENT,
        "data": ReadRpcYieldCreated {
            yield_id: YIELD_ID,
            domain_id: READ_RPC_DOMAIN_ID,
        },
    });
    format!("{EVENT_JSON_PREFIX}{event}")
}

fn respond_read_rpc_args(yield_id: YieldId) -> ReadRpcRespondArgs {
    ReadRpcRespondArgs::new(
        yield_id,
        ReadRpcOutcome::Verified {},
        SignatureResponse::Secp256k1(K256Signature {
            big_r: K256AffinePoint {
                affine_point: [0x22; 33],
            },
            s: K256Scalar { scalar: [0x33; 32] },
            recovery_id: 0,
        }),
    )
}

fn respond_read_rpc_receipt(yield_id: YieldId) -> ReceiptView {
    receipt_with_actions(vec![respond_read_rpc_function_call(yield_id)])
}

fn respond_read_rpc_function_call(yield_id: YieldId) -> ActionView {
    function_call(RESPOND_READ_RPC, respond_read_rpc_args(yield_id))
}
