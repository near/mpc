use std::sync::Arc;

use near_account_id::AccountId;
use near_async::messaging::CanSendAsync as _;
use near_contract_transport::{ObservedState, SerializedObservation, ViewArgs};
use near_indexer_primitives::{
    types::{BlockReference, Finality},
    views::BlockView,
};

use crate::types::LatestFinalBlockInfo;
use crate::{
    account_id_compat,
    errors::{NearViewClientError, NearViewClientQuery},
    primitives::FetchLatestFinalBlockInfo,
};

/// Arc-wrapper around near-internal struct
#[derive(Clone)]
pub(crate) struct NearViewClientActorHandle {
    view_client:
        Arc<near_async::multithread::MultithreadRuntimeHandle<near_client::ViewClientActor>>,
}

impl NearViewClientActorHandle {
    pub(crate) fn new(
        view_client: near_async::multithread::MultithreadRuntimeHandle<
            near_client::ViewClientActor,
        >,
    ) -> Self {
        Self {
            view_client: Arc::new(view_client),
        }
    }
}

impl NearViewClientActorHandle {
    /// calls view method contract_id::method_name(args) at `block_reference` and returns the result
    pub(crate) async fn view_near(
        &self,
        block_reference: BlockReference,
        contract_id: &AccountId,
        view_args: ViewArgs,
    ) -> Result<SerializedObservation, NearViewClientError> {
        let method_name = view_args.method_name;
        let query = near_client::Query {
            block_reference,
            request: near_indexer_primitives::views::QueryRequest::CallFunction {
                account_id: account_id_compat::to_near_internal(contract_id),
                method_name: method_name.clone(),
                args: view_args.args.into(),
                state_init: None,
            },
        };

        let send_result = self.view_client.send_async(query).await;

        let response_result = send_result.map_err(|err| NearViewClientError::AsyncSendError {
            query: NearViewClientQuery::ViewMethod {
                contract_id: contract_id.clone(),
                method_name: method_name.to_string(),
            },
            message: err.to_string(),
        })?;

        let response = response_result.map_err(|err| NearViewClientError::ResponseError {
            query: NearViewClientQuery::ViewMethod {
                contract_id: contract_id.clone(),
                method_name: method_name.to_string(),
            },
            message: err.to_string(),
        })?;

        let variant = match response.kind {
            near_indexer_primitives::views::QueryResponseKind::CallResult(call_result) => {
                return Ok(ObservedState {
                    observed_at: response.block_height.into(),
                    value: call_result.result,
                });
            }
            near_indexer_primitives::views::QueryResponseKind::ViewAccount(_) => "ViewAccount",
            near_indexer_primitives::views::QueryResponseKind::ViewCode(_) => "ViewCode",
            near_indexer_primitives::views::QueryResponseKind::ViewState(_) => "ViewState",
            near_indexer_primitives::views::QueryResponseKind::AccessKey(_) => "AccessKey",
            near_indexer_primitives::views::QueryResponseKind::AccessKeyList(_) => "AccessKeyList",
            near_indexer_primitives::views::QueryResponseKind::GasKeyNonces(_) => "GasKeyNonces",
        };

        Err(NearViewClientError::UnexpectedResponseError {
            query: NearViewClientQuery::ViewMethod {
                contract_id: contract_id.clone(),
                method_name: method_name.to_string(),
            },
            message: format!("expected CallResult, got {variant}"),
        })
    }

    pub(crate) async fn latest_final_block(&self) -> Result<BlockView, NearViewClientError> {
        let block_query = near_client::GetBlock(BlockReference::Finality(Finality::Final));
        let send_result = self.view_client.send_async(block_query).await;
        let response_result = send_result.map_err(|err| NearViewClientError::AsyncSendError {
            query: NearViewClientQuery::LatestFinalBlock,
            message: err.to_string(),
        })?;
        response_result.map_err(|err| NearViewClientError::ResponseError {
            query: NearViewClientQuery::LatestFinalBlock,
            message: err.to_string(),
        })
    }
}

impl FetchLatestFinalBlockInfo for NearViewClientActorHandle {
    type Error = NearViewClientError;
    /// queries the near view client for the latest final block info
    async fn fetch_latest_final_block_info(&self) -> Result<LatestFinalBlockInfo, Self::Error> {
        let block = self.latest_final_block().await?;
        Ok(LatestFinalBlockInfo {
            observed_at: block.header.height.into(),
            value: block.header.hash,
        })
    }
}
