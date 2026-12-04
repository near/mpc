use foreign_chain_inspector::http_client::HttpClient;
use mpc_node_config::ForeignChainsConfig;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::Instrument;

use super::node_outcome::{CannotInspect, NodeOutcome, find_node_outcome};
use super::open_requests::{InspectionTicket, OpenReadRpcRequests};
use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::indexer::foreign_chain::ForeignChainWhitelist;
use crate::providers::verify_foreign_tx::sign::ensure_chain_is_available;
use crate::providers::verify_foreign_tx::{ForeignChainInspectors, VerifyForeignTxProvider};
use crate::types::ReadRpcRequest;

/// Bounds tasks and provider calls in flight under a flood of `read_rpc` calls.
pub(crate) const MAX_CONCURRENT_INSPECTIONS_AT_FINALITY: usize = 32;

pub(crate) trait InspectReadRpc {
    fn inspect_read_rpc(
        &self,
        request: &ReadRpcRequest,
    ) -> impl Future<Output = Result<NodeOutcome, CannotInspect>> + Send;
}

pub(crate) struct ReadRpcInspector<'provider> {
    inspectors: &'provider ForeignChainInspectors<HttpClient>,
    foreign_chains: &'provider ForeignChainsConfig,
    supporters_by_foreign_chain: &'provider watch::Receiver<SupportersByForeignChain>,
    foreign_chain_whitelist: &'provider watch::Receiver<ForeignChainWhitelist>,
}

impl VerifyForeignTxProvider {
    pub(crate) fn read_rpc_inspector(&self) -> ReadRpcInspector<'_> {
        ReadRpcInspector {
            inspectors: &self.inspectors,
            foreign_chains: &self.config.foreign_chains,
            supporters_by_foreign_chain: &self.supporters_by_foreign_chain,
            foreign_chain_whitelist: &self.foreign_chain_whitelist,
        }
    }

    pub(crate) fn open_read_rpc_requests(&self) -> &OpenReadRpcRequests {
        &self.open_read_rpc_requests
    }
}

impl InspectReadRpc for ReadRpcInspector<'_> {
    async fn inspect_read_rpc(
        &self,
        request: &ReadRpcRequest,
    ) -> Result<NodeOutcome, CannotInspect> {
        ensure_chain_is_available(
            &self.supporters_by_foreign_chain.borrow(),
            request.request.chain(),
        )?;
        find_node_outcome(
            self.inspectors,
            self.foreign_chains,
            self.foreign_chain_whitelist,
            &request.request,
            &request.expected_values,
        )
        .await
    }
}

/// Holds a finality inspection ticket and concurrency permit while the inspection runs.
pub(crate) struct InspectionAtFinality {
    ticket: InspectionTicket,
    permit: OwnedSemaphorePermit,
}

/// Returns at most one [`InspectionAtFinality`] per free permit. Remaining final requests wait
/// for a later call.
pub(crate) fn inspections_at_finality(
    open_requests: &OpenReadRpcRequests,
    permits: &Arc<Semaphore>,
) -> Vec<InspectionAtFinality> {
    let free_permits: Vec<OwnedSemaphorePermit> =
        std::iter::from_fn(|| permits.clone().try_acquire_owned().ok()).collect();
    open_requests
        .take_final_uninspected(free_permits.len())
        .into_iter()
        .zip(free_permits)
        .map(|(ticket, permit)| InspectionAtFinality { ticket, permit })
        .collect()
}

pub(crate) async fn inspect_at_finality(
    inspector: &impl InspectReadRpc,
    open_requests: &OpenReadRpcRequests,
    inspection: InspectionAtFinality,
) {
    let InspectionAtFinality {
        ticket,
        permit: _permit,
    } = inspection;
    if let Some(request) = open_requests.open_request(ticket.id()) {
        let _ = inspect_with_ticket(inspector, open_requests, &request, Some(ticket)).await;
    }
}

pub(crate) async fn inspect_and_keep_outcome(
    inspector: &impl InspectReadRpc,
    open_requests: &OpenReadRpcRequests,
    request: &ReadRpcRequest,
) -> Result<NodeOutcome, CannotInspect> {
    let ticket = open_requests.start_inspection(request.id);
    inspect_with_ticket(inspector, open_requests, request, ticket).await
}

async fn inspect_with_ticket(
    inspector: &impl InspectReadRpc,
    open_requests: &OpenReadRpcRequests,
    request: &ReadRpcRequest,
    ticket: Option<InspectionTicket>,
) -> Result<NodeOutcome, CannotInspect> {
    let span = tracing::info_span!(
        target: "mpc",
        "read_rpc inspection",
        read_rpc_id = %request.id,
        yield_id = ?request.yield_id,
        chain = request.request.chain().label(),
    );
    let result = async {
        let result = inspector.inspect_read_rpc(request).await;
        match &result {
            Ok(outcome) => tracing::debug!(target: "mpc", ?outcome, "inspected request"),
            Err(err) => tracing::debug!(target: "mpc", %err, "cannot inspect the request"),
        }
        result
    }
    .instrument(span)
    .await;
    if let Some(ticket) = ticket {
        let conclusive = result
            .as_ref()
            .ok()
            .copied()
            .and_then(NodeOutcome::conclusive);
        open_requests.finish_inspection(ticket, conclusive);
    }
    result
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
