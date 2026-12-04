use std::sync::Arc;
use std::time::Duration;

use tokio::time::{self, Instant};

use super::{InspectionTicket, LatestInspection, OpenReadRpcRequests};
use crate::providers::verify_foreign_tx::FOREIGN_CHAIN_INSPECTION_TIMEOUT;
use crate::types::{ReadRpcId, ReadRpcRequest};

pub(crate) const MAX_WAIT_FOR_INSPECTION: Duration =
    FOREIGN_CHAIN_INSPECTION_TIMEOUT.saturating_add(INSPECTION_GRACE);

/// Gives an inspection time after [`FOREIGN_CHAIN_INSPECTION_TIMEOUT`] to collect responses and
/// compute the outcome.
const INSPECTION_GRACE: Duration = Duration::from_secs(1);

impl OpenReadRpcRequests {
    /// A peer can start a computation before this node indexes the request. The caller must set
    /// a time limit in case `id` never opens. Returns [`None`] if the request closes before the
    /// read completes.
    pub(crate) async fn wait_for_open_request(&self, id: ReadRpcId) -> Option<Arc<ReadRpcRequest>> {
        let mut updates = self.shared.updates.subscribe();
        updates
            .wait_for(|()| self.open_request(id).is_some())
            .await
            .ok()?;
        self.open_request(id)
    }

    /// Waits until `id` has no inspection in flight, `id` closes or `deadline` passes. Returns
    /// [`Self::latest_inspection`].
    pub(crate) async fn wait_for_inspection(
        &self,
        id: ReadRpcId,
        deadline: Instant,
    ) -> Option<LatestInspection> {
        let mut updates = self.shared.updates.subscribe();
        let settled =
            updates.wait_for(|()| !self.inspecting(id) || self.open_request(id).is_none());
        let _ = time::timeout_at(deadline, settled).await;
        self.latest_inspection(id)
    }

    fn inspecting(&self, id: ReadRpcId) -> bool {
        self.state()
            .requests
            .get(&id)
            .is_some_and(|tracked| tracked.inspections_in_flight > 0)
    }
}

impl InspectionTicket {
    pub(crate) fn id(&self) -> ReadRpcId {
        self.id
    }
}

impl Drop for InspectionTicket {
    fn drop(&mut self) {
        {
            let mut state = self.shared.state();
            if let Some(tracked) = state.requests.get_mut(&self.id)
                && self.sequence > tracked.created_sequence
            {
                tracked.inspections_in_flight = tracked.inspections_in_flight.saturating_sub(1);
            }
        }
        self.shared.updates.send_replace(());
    }
}
