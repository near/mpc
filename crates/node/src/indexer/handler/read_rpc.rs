use crate::types::VerifyForeignTxId;
use mpc_primitives::domain::DomainId;
use near_account_id::AccountId;
use near_indexer_primitives::CryptoHash;
use near_indexer_primitives::types::FunctionArgs;
use near_indexer_primitives::views::{
    ActionView, ExecutionOutcomeWithIdView, ExecutionStatusView, ReceiptEnumView, ReceiptView,
};
use near_mpc_contract_interface::call_args::{ReadRpcArgs, ReadRpcRespondArgs};
use near_mpc_contract_interface::events::ReadRpcYieldCreated;
use near_mpc_contract_interface::method_names::{READ_RPC, RESPOND_READ_RPC};
use near_mpc_contract_interface::types::ReadRpcRequestArgs;
use near_mpc_contract_interface::types::YieldId;

/// An indexed [`READ_RPC`] request with the [`YieldId`] and [`DomainId`] from its
/// [`ReadRpcYieldCreated`] event. The enclosing [`ChainBlockUpdate`](super::ChainBlockUpdate)
/// provides the block height.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct ReadRpcRequestFromChain {
    /// Receipt id of the yield callback.
    pub read_rpc_id: VerifyForeignTxId,
    pub receipt_id: CryptoHash,
    pub yield_id: YieldId,
    pub domain_id: DomainId,
    pub request: ReadRpcRequestArgs,
}

#[derive(Debug, thiserror::Error)]
enum ReadRpcCallError {
    #[error("invalid arguments: {0}")]
    InvalidArgs(serde_json::Error),
    #[error("receipt logged no read_rpc_yield_created event")]
    NoEvent,
    #[error("receipt logged {0} read_rpc_yield_created events, expected 1")]
    SeveralEvents(usize),
}

pub(crate) fn try_get_read_rpc_request(
    receipt: &ReceiptView,
    execution_outcome: &ExecutionOutcomeWithIdView,
    args: &FunctionArgs,
) -> Option<ReadRpcRequestFromChain> {
    let outcome = &execution_outcome.outcome;
    let ExecutionStatusView::SuccessReceiptId(next_receipt_id) = outcome.status else {
        return None;
    };
    let parsed = serde_json::from_slice::<ReadRpcArgs>(args)
        .map_err(ReadRpcCallError::InvalidArgs)
        .and_then(|args| {
            find_yield_created_event(&outcome.logs).map(|event| ReadRpcRequestFromChain {
                read_rpc_id: VerifyForeignTxId::from(next_receipt_id),
                receipt_id: receipt.receipt_id,
                yield_id: event.yield_id,
                domain_id: event.domain_id,
                request: args.request,
            })
        });
    match parsed {
        Ok(request) => {
            tracing::info!(
                target: "mpc",
                receipt_id = %request.receipt_id,
                next_receipt_id = %request.read_rpc_id,
                caller_id = receipt.predecessor_id.to_string(),
                yield_id = ?request.yield_id,
                domain_id = ?request.domain_id,
                request = ?request.request.request,
                domain_public_key = ?request.request.domain_public_key,
                expected_values = request.request.expected_values.len(),
                "indexed new `{READ_RPC}` function call",
            );
            Some(request)
        }
        Err(err) => {
            tracing::warn!(
                target: "mpc",
                %err,
                receipt_id = %receipt.receipt_id,
                "skipping `{READ_RPC}` call",
            );
            None
        }
    }
}

fn find_yield_created_event(logs: &[String]) -> Result<ReadRpcYieldCreated, ReadRpcCallError> {
    let events: Vec<ReadRpcYieldCreated> = logs
        .iter()
        .filter_map(|line| ReadRpcYieldCreated::from_log_line(line))
        .collect();
    <[ReadRpcYieldCreated; 1]>::try_from(events)
        .map(|[event]| event)
        .map_err(|events| match events.len() {
            0 => ReadRpcCallError::NoEvent,
            count => ReadRpcCallError::SeveralEvents(count),
        })
}

/// Any account can call [`RESPOND_READ_RPC`] with an arbitrary [`YieldId`]. Only a call that
/// succeeds on the MPC contract resumes the yield. All actions in a receipt succeed or fail
/// together.
pub(crate) fn try_index_read_rpc_responses(
    receipt: &ReceiptView,
    execution_outcome: &ExecutionOutcomeWithIdView,
    mpc_contract_id: &AccountId,
) -> Vec<YieldId> {
    let outcome = &execution_outcome.outcome;
    let succeeded = matches!(
        outcome.status,
        ExecutionStatusView::SuccessValue(_) | ExecutionStatusView::SuccessReceiptId(_)
    );
    let ReceiptEnumView::Action { actions, .. } = &receipt.receipt else {
        return Vec::new();
    };
    let on_mpc_contract = receipt.receiver_id.as_str() == mpc_contract_id.as_str()
        && outcome.executor_id.as_str() == mpc_contract_id.as_str();
    if !on_mpc_contract || !succeeded {
        return Vec::new();
    }
    actions
        .iter()
        .filter_map(|action| match action {
            ActionView::FunctionCall {
                method_name, args, ..
            } if method_name == RESPOND_READ_RPC => try_get_respond_yield_id(receipt, args),
            _ => None,
        })
        .collect()
}

fn try_get_respond_yield_id(receipt: &ReceiptView, args: &FunctionArgs) -> Option<YieldId> {
    match serde_json::from_slice::<ReadRpcRespondArgs>(args) {
        Ok(args) => Some(args.yield_id),
        Err(err) => {
            tracing::warn!(
                target: "mpc",
                %err,
                receipt_id = %receipt.receipt_id,
                "failed to parse `{RESPOND_READ_RPC}` arguments",
            );
            None
        }
    }
}
