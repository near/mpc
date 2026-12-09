#![allow(non_snake_case)]

use crate::sandbox::common::{self, SandboxTestSetup};
use crate::sandbox::utils::consts::SIGNATURE_TIMEOUT_BLOCKS;
use crate::sandbox::utils::shared_key_utils::DomainKey;
use crate::sandbox::utils::transactions::CallMpcContract;
use mpc_contract::errors::{InvalidParameters, RequestError, RespondError};
use near_account_id::AccountId;
use near_jsonrpc_client::JsonRpcClient;
use near_jsonrpc_client::methods::tx_status::{
    RpcTransactionError, RpcTransactionStatusRequest, TransactionInfo,
};
use near_mpc_contract_interface::events::ReadRpcYieldCreated;
use near_mpc_contract_interface::types::{
    self as dtos, ForeignTxSignPayload, ForeignTxSignPayloadV2, ReadRpcOutcome, ReadRpcRequestArgs,
    ReadRpcResponse, YieldId,
};
use near_mpc_sdk::foreign_chain;
use near_primitives::views::{ExecutionStatusView, FinalExecutionStatus, TxExecutionStatus};
use near_workspaces::CryptoHash;
use near_workspaces::operations::TransactionStatus;
use rand::{SeedableRng, rngs::StdRng};
use rstest::rstest;
use std::assert_matches;
use std::fmt::Display;
use std::time::Duration;
use test_utils::sandbox::SandboxWorker;

struct PendingReadRpc {
    request_args: ReadRpcRequestArgs,
    transaction: TransactionStatus,
    announced: AnnouncedYield,
}

struct AnnouncedYield {
    event: ReadRpcYieldCreated,
    request_block_height: dtos::BlockHeight,
}

impl PendingReadRpc {
    fn yield_id(&self) -> YieldId {
        self.announced.event.yield_id
    }

    fn signed_response(&self, outcome: ReadRpcOutcome, key: &DomainKey) -> ReadRpcResponse {
        let payload = ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
            request: self.request_args.request.clone(),
            expected_values_hash: dtos::hash_expected_values(&self.request_args.expected_values)
                .unwrap(),
            request_block_height: self.announced.request_block_height,
            yield_id: self.yield_id(),
            outcome,
        });
        let signed = common::sign_foreign_tx_payload(&payload, key.as_secp256k1());
        ReadRpcResponse {
            payload_hash: signed.payload_hash,
            signature: signed.signature,
            request_block_height: self.announced.request_block_height,
            yield_id: self.yield_id(),
            outcome,
        }
    }
}

async fn setup_with_read_rpc() -> SandboxTestSetup {
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .with_read_rpc()
        .build(&mut StdRng::seed_from_u64(42))
        .await;
    common::make_foreign_chain_available(
        dtos::ForeignChain::Ethereum,
        &setup.contract,
        &setup.mpc_signer_accounts,
    )
    .await;
    setup
}

async fn submit_read_rpc(setup: &SandboxTestSetup) -> PendingReadRpc {
    let caller = setup.worker.dev_create_account().await.unwrap();
    let request_args = ReadRpcRequestArgs {
        request: common::ethereum_evm_request(),
        domain_public_key: setup.foreign_tx_key().domain_public_key.clone().into(),
        expected_values: common::evm_block_hash_extracted_values(),
    };
    let transaction = caller
        .call_mpc_async(setup.contract.id())
        .read_rpc(request_args.clone())
        .await
        .unwrap();
    let announced = await_announced_yield(&setup.worker, setup.contract.id(), &transaction).await;
    PendingReadRpc {
        request_args,
        transaction,
        announced,
    }
}

/// The caller's transaction completes only after the yield resumes. The event comes from its
/// partial outcomes.
async fn await_announced_yield(
    worker: &SandboxWorker,
    contract_id: &AccountId,
    transaction: &TransactionStatus,
) -> AnnouncedYield {
    const TIMEOUT: Duration = Duration::from_secs(10);
    const POLL_INTERVAL: Duration = Duration::from_millis(200);

    tokio::time::timeout(TIMEOUT, async {
        loop {
            if let Some(announced) = find_announced_yield(worker, contract_id, transaction).await {
                return announced;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .expect("timed out waiting for the read_rpc_yield_created event")
}

async fn find_announced_yield(
    worker: &SandboxWorker,
    contract_id: &AccountId,
    transaction: &TransactionStatus,
) -> Option<AnnouncedYield> {
    let request = RpcTransactionStatusRequest {
        transaction_info: TransactionInfo::TransactionId {
            tx_hash: near_primitives::hash::CryptoHash(transaction.hash().0),
            sender_account_id: transaction.sender_id().clone(),
        },
        wait_until: TxExecutionStatus::Included,
    };
    let response = match JsonRpcClient::connect(worker.rpc_addr())
        .call(request)
        .await
    {
        Ok(response) => response,
        Err(err) => match err.handler_error() {
            Some(
                RpcTransactionError::UnknownTransaction { .. }
                | RpcTransactionError::TimeoutError(_),
            ) => return None,
            _ => panic!("the transaction status request failed: {err:?}"),
        },
    };
    let outcome = response.final_execution_outcome?.into_outcome();
    if let FinalExecutionStatus::Failure(failure) = &outcome.status {
        panic!("the `read_rpc` transaction failed: {failure:?}");
    }
    // Nodes read the event only from a successful receipt of the contract.
    let (block_hash, event) = outcome
        .receipts_outcome
        .iter()
        .filter(|receipt| {
            &receipt.outcome.executor_id == contract_id
                && matches!(
                    receipt.outcome.status,
                    ExecutionStatusView::SuccessValue(_) | ExecutionStatusView::SuccessReceiptId(_)
                )
        })
        .find_map(|receipt| {
            let event = receipt
                .outcome
                .logs
                .iter()
                .find_map(|line| ReadRpcYieldCreated::from_log_line(line))?;
            Some((receipt.block_hash, event))
        })?;
    let block = worker
        .view_block()
        .block_hash(CryptoHash(block_hash.0))
        .await
        .unwrap();
    Some(AnnouncedYield {
        event,
        request_block_height: dtos::BlockHeight::from(block.height()),
    })
}

/// Returns the error message of a rejected response.
async fn respond_as_participant(
    setup: &SandboxTestSetup,
    response: &ReadRpcResponse,
) -> Result<(), String> {
    setup.mpc_signer_accounts[0]
        .call_mpc(setup.contract.id())
        .respond_read_rpc(
            response.yield_id,
            response.outcome,
            response.signature.clone(),
        )
        .await
        .unwrap()
        .into_result()
        .map(|_| ())
        .map_err(|err| err.to_string())
}

/// `ExecutionFailure` formats `FunctionCallError` with `Debug`, so its `Display` output quotes the
/// panic message.
fn contract_panic(error: impl Display) -> String {
    format!(
        "Action #0: ExecutionError({:?})",
        format!("Smart contract panicked: {error}")
    )
}

async fn returned_response(transaction: TransactionStatus) -> ReadRpcResponse {
    transaction
        .await
        .unwrap()
        .into_result()
        .unwrap()
        .json()
        .unwrap()
}

#[rstest]
#[case::verified(ReadRpcOutcome::Verified {})]
#[case::negative(ReadRpcOutcome::Negative {})]
#[case::inconclusive(ReadRpcOutcome::Inconclusive {})]
#[tokio::test]
async fn read_rpc__should_return_each_signed_outcome_to_the_caller(
    #[case] outcome: ReadRpcOutcome,
) {
    // Given
    let setup = setup_with_read_rpc().await;
    let key = setup.foreign_tx_key();
    let pending = submit_read_rpc(&setup).await;
    let expected = pending.signed_response(outcome, key);

    // When
    let respond_result = respond_as_participant(&setup, &expected).await;

    // Then
    assert_eq!(respond_result, Ok(()));
    assert_eq!(pending.announced.event.domain_id, key.domain_id());
    let response = returned_response(pending.transaction).await;
    assert_eq!(response, expected);
    assert_matches!(
        foreign_chain::verify_read_rpc_response(&pending.request_args, &response),
        Ok(_)
    );
}

#[tokio::test]
async fn read_rpc__should_remove_only_its_own_request_on_timeout() {
    const BLOCKS_BETWEEN_REQUESTS: u64 = 150;

    // Given
    let setup = setup_with_read_rpc().await;
    let key = setup.foreign_tx_key();
    let outcome = ReadRpcOutcome::Verified {};
    let timed_out = submit_read_rpc(&setup).await;
    setup
        .worker
        .fast_forward(BLOCKS_BETWEEN_REQUESTS)
        .await
        .unwrap();
    let open = submit_read_rpc(&setup).await;
    let late_response = timed_out.signed_response(outcome, key);
    let open_response = open.signed_response(outcome, key);

    // When
    setup
        .worker
        .fast_forward(SIGNATURE_TIMEOUT_BLOCKS - BLOCKS_BETWEEN_REQUESTS)
        .await
        .unwrap();
    let timed_out_result = timed_out
        .transaction
        .await
        .unwrap()
        .into_result()
        .map(|_| ())
        .map_err(|err| err.to_string());
    let late_result = respond_as_participant(&setup, &late_response).await;
    let open_result = respond_as_participant(&setup, &open_response).await;

    // Then
    assert_ne!(late_response.yield_id, open_response.yield_id);
    assert_eq!(timed_out_result, Err(contract_panic(RequestError::Timeout)));
    assert_eq!(
        late_result,
        Err(contract_panic(InvalidParameters::RequestNotFound))
    );
    assert_eq!(open_result, Ok(()));
    assert_eq!(returned_response(open.transaction).await, open_response);
}

#[tokio::test]
async fn respond_read_rpc__should_reject_a_wrong_outcome_and_resume_the_yield_once() {
    // Given
    let setup = setup_with_read_rpc().await;
    let key = setup.foreign_tx_key();
    let pending = submit_read_rpc(&setup).await;
    let expected = pending.signed_response(ReadRpcOutcome::Verified {}, key);
    let wrong_outcome = ReadRpcResponse {
        outcome: ReadRpcOutcome::Negative {},
        ..expected.clone()
    };

    // When
    let rejected_result = respond_as_participant(&setup, &wrong_outcome).await;
    let accepted_result = respond_as_participant(&setup, &expected).await;
    let repeated_result = respond_as_participant(&setup, &expected).await;

    // Then
    assert_eq!(
        rejected_result,
        Err(contract_panic(RespondError::InvalidSignature))
    );
    assert_eq!(accepted_result, Ok(()));
    assert_eq!(
        repeated_result,
        Err(contract_panic(InvalidParameters::RequestNotFound))
    );
    assert_eq!(returned_response(pending.transaction).await, expected);
}
