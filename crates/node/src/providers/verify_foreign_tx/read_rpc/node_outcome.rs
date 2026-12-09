use foreign_chain_inspector::contract_interface_conversions::ConversionError;
use foreign_chain_inspector::http_client::HttpClient;
use foreign_chain_inspector::inspection_request::InspectionRequest;
use foreign_chain_inspector::{ConclusiveOutcome, Inconclusive, RpcQuorum};
use mpc_node_config::ForeignChainsConfig;
use near_mpc_contract_interface::types as dtos;
use tokio::sync::watch;

use crate::indexer::foreign_chain::ForeignChainWhitelist;
use crate::providers::verify_foreign_tx::inspect_request::{
    self, InspectInFanOut, InspectWithFanOut, NoInspector,
};
use crate::providers::verify_foreign_tx::sign::{self, ChainNotAvailableError, NoRpcQuorumError};
use crate::providers::verify_foreign_tx::{
    FOREIGN_CHAIN_INSPECTION_TIMEOUT, ForeignChainInspectors, MeasuredFanOut,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeOutcome {
    Verified,
    Negative,
    Inconclusive,
}

/// The node must abstain from every computation for the request. It must never lead one.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CannotInspect {
    #[error(transparent)]
    ChainNotAvailable(#[from] ChainNotAvailableError),
    #[error(transparent)]
    NoRpcQuorum(#[from] NoRpcQuorumError),
    #[error(transparent)]
    NoInspector(#[from] NoInspector),
    #[error("cannot convert request or expected value: {0}")]
    Conversion(#[from] ConversionError),
}

/// Asks every configured provider about `request` and compares the answers with
/// `expected_values`.
pub(crate) async fn find_node_outcome(
    inspectors: &ForeignChainInspectors<HttpClient>,
    foreign_chains: &ForeignChainsConfig,
    whitelist: &watch::Receiver<ForeignChainWhitelist>,
    request: &dtos::ForeignChainRpcRequest,
    expected_values: &[dtos::ExtractedValue],
) -> Result<NodeOutcome, CannotInspect> {
    let quorum = sign::rpc_quorum(foreign_chains, &whitelist.borrow(), request.chain())?;
    inspect_request::inspect_request(
        inspectors,
        &quorum,
        request,
        FindNodeOutcome { expected_values },
    )
    .await
}

struct FindNodeOutcome<'values> {
    expected_values: &'values [dtos::ExtractedValue],
}

impl InspectWithFanOut for FindNodeOutcome<'_> {
    type Output = NodeOutcome;
    type Error = CannotInspect;

    async fn inspect<Inspector: InspectInFanOut>(
        self,
        fan_out: &MeasuredFanOut<Inspector>,
        quorum: &RpcQuorum,
        InspectionRequest {
            tx_id,
            finality,
            extractors,
        }: InspectionRequest<
            Inspector::TransactionId,
            Inspector::Finality,
            Inspector::Extractor,
        >,
    ) -> Result<NodeOutcome, CannotInspect> {
        let expected_values = chain_values(self.expected_values)?;
        let outcome = fan_out
            .inspect_outcome(
                quorum,
                FOREIGN_CHAIN_INSPECTION_TIMEOUT,
                tx_id,
                finality,
                extractors,
                &expected_values,
            )
            .await;
        Ok(outcome.into())
    }
}

/// This conversion is one to one. Comparing chain values gives the same result as comparing
/// [`dtos::ExtractedValue`] values.
fn chain_values<Value>(values: &[dtos::ExtractedValue]) -> Result<Vec<Value>, ConversionError>
where
    Value: TryFrom<dtos::ExtractedValue, Error = ConversionError>,
{
    values.iter().cloned().map(Value::try_from).collect()
}

impl NodeOutcome {
    pub(crate) fn conclusive(self) -> Option<ConclusiveOutcome> {
        match self {
            Self::Verified => Some(ConclusiveOutcome::Verified),
            Self::Negative => Some(ConclusiveOutcome::Negative),
            Self::Inconclusive => None,
        }
    }
}

impl From<Result<ConclusiveOutcome, Inconclusive>> for NodeOutcome {
    fn from(outcome: Result<ConclusiveOutcome, Inconclusive>) -> Self {
        match outcome {
            Ok(ConclusiveOutcome::Verified) => Self::Verified,
            Ok(ConclusiveOutcome::Negative) => Self::Negative,
            Err(Inconclusive::ProvidersDisagree | Inconclusive::SubQuorum { .. }) => {
                Self::Inconclusive
            }
        }
    }
}

impl From<NodeOutcome> for dtos::ReadRpcOutcome {
    fn from(outcome: NodeOutcome) -> Self {
        match outcome {
            NodeOutcome::Verified => Self::Verified {},
            NodeOutcome::Negative => Self::Negative {},
            NodeOutcome::Inconclusive => Self::Inconclusive {},
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
