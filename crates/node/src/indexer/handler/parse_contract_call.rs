//! The functions in this file work on the application boundary: they parse the arguments of
//! contract calls received from the indexer into the contract's request types.

use crate::types::{CKDId, SignatureId, VerifyForeignTxId};
use near_indexer_primitives::{CryptoHash, types::FunctionArgs, views::ReceiptView};
use near_mpc_contract_interface as dtos;

pub(super) fn parse_sign_call(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &str,
) -> Option<(SignatureId, dtos::types::SignatureRequest)> {
    let dtos_sign_args = match serde_json::from_slice::<'_, dtos::call_args::SignArgs>(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    let request = dtos_sign_args.request;
    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?request,
        "indexed new `{}` function call", expected_name
    );
    let predecessor_id = super::try_convert_predecessor_id(receipt, expected_name)?;
    Some((
        next_receipt_id,
        dtos::types::SignatureRequest::new(
            request.domain_id,
            request.payload,
            &predecessor_id,
            &request.path,
        ),
    ))
}

pub(super) fn parse_ckd_call(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &str,
) -> Option<(CKDId, dtos::types::CKDRequest)> {
    let dtos_ckd_args = match serde_json::from_slice::<'_, dtos::call_args::RequestAppPrivateKeyArgs>(
        args,
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    let predecessor_id = super::try_convert_predecessor_id(receipt, expected_name)?;

    let ckd_request = dtos::types::CKDRequest::new(
        dtos_ckd_args.request.app_public_key,
        dtos_ckd_args.request.domain_id,
        &predecessor_id,
        &dtos_ckd_args.request.derivation_path,
    );

    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?ckd_request,
        "indexed new `{}` function call", expected_name
    );
    Some((next_receipt_id, ckd_request))
}

pub(super) fn parse_verify_foreign_tx_call(
    receipt: &ReceiptView,
    next_receipt_id: CryptoHash,
    args: &FunctionArgs,
    expected_name: &str,
) -> Option<(
    VerifyForeignTxId,
    dtos::types::VerifyForeignTransactionRequest,
)> {
    let dtos_verify_foreign_tx_args = match serde_json::from_slice::<
        '_,
        dtos::call_args::VerifyForeignTransactionArgs,
    >(args)
    {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(target: "mpc", %err, "failed to parse `{}` arguments", expected_name);
            return None;
        }
    };

    tracing::info!(
        target: "mpc",
        receipt_id = %receipt.receipt_id,
        next_receipt_id = %next_receipt_id,
        caller_id = receipt.predecessor_id.to_string(),
        request = ?dtos_verify_foreign_tx_args.request,
        "indexed new `{}` function call", expected_name
    );
    Some((
        next_receipt_id,
        dtos::types::VerifyForeignTransactionRequest {
            request: dtos_verify_foreign_tx_args.request.request,
            domain_id: dtos_verify_foreign_tx_args.request.domain_id,
            payload_version: dtos_verify_foreign_tx_args.request.payload_version,
            expected_payload_hash: dtos_verify_foreign_tx_args.request.expected_payload_hash,
        },
    ))
}
