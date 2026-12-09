use super::*;
use mpc_primitives::domain::DomainId;
use near_indexer_primitives::near_primitives::errors::{
    ActionError, ActionErrorKind, FunctionCallError, TxExecutionError,
};
use near_indexer_primitives::types::{Balance, Gas};
use near_indexer_primitives::views::{ExecutionMetadataView, ExecutionOutcomeView};
use near_mpc_contract_interface::call_args::{
    RequestAppPrivateKeyArgs, SignArgs as SignCallArgs, VerifyForeignTransactionArgs,
};
use near_mpc_contract_interface::types::{
    CKDAppPublicKey, CKDRequest, CKDRequestArgs, EvmExtractor, EvmFinality, EvmRpcRequest, EvmTxId,
    ForeignChainRpcRequest, ForeignTxPayloadVersion, Payload, SignRequestArgs, SignatureRequest,
    VerifyForeignTransactionRequest, VerifyForeignTransactionRequestArgs,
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
#[case::two_function_calls(
    receipt_with_actions(vec![sign_function_call(), sign_function_call()]),
    succeeded()
)]
#[case::transfer_action(
    receipt_with_actions(vec![ActionView::Transfer { deposit: Balance::from_yoctonear(1) }]),
    succeeded()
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
