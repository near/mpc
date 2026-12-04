use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chain_gateway::event_subscriber::recent_blocks_tracker::BlockStatusHandle;
use foreign_chain_inspector::ConclusiveOutcome;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types::{ExtractedValue, YieldId};
use tokio::sync::watch;

use crate::requests::queue::REQUEST_EXPIRATION_BLOCKS;
use crate::types::{ReadRpcId, ReadRpcRequest};

/// Tracks indexed `read_rpc` requests and the local node outcome for each.
///
/// An execution is open while its block is canonical and no canonical block answers its
/// [`YieldId`]. The indexer sees no `read_rpc` timeout, so the store expires executions once
/// their block is [`REQUEST_EXPIRATION_BLOCKS`] blocks old.
///
/// A fork can run a call again with another [`YieldId`], or assign the same [`YieldId`] to
/// another call. The store tracks each execution separately and matches responses only on the
/// same fork.
///
/// The node keeps this state only in memory. After a restart, it tracks only requests it
/// indexes again.
pub(crate) struct OpenReadRpcRequests {
    limits: Limits,
    shared: Arc<Shared>,
}

/// Orders concurrent inspections in [`OpenReadRpcRequests::finish_inspection`]. The inspection
/// stays in flight while this ticket lives.
pub(crate) struct InspectionTicket {
    shared: Arc<Shared>,
    id: ReadRpcId,
    sequence: u64,
}

/// [`InspectionTicket`] holds this part too, so a scheduled inspection can move into a task.
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Wakes waiters after each block and each inspection that ends.
    updates: watch::Sender<()>,
}

/// Caps memory use under a flood of `read_rpc` calls.
///
/// At [`MAX_EXECUTIONS`], the store refuses new requests so they time out on chain. At
/// [`MAX_EXPECTED_VALUE_BYTES`], the store evicts the execution with the most expected value
/// bytes if it has more than the new request. Otherwise it refuses the new request. A few large
/// calls cannot block small ones.
///
/// Excluding expected values, each execution uses under 4 KiB. A [`Vec`] can allocate up to
/// twice its length, so expected values use at most twice their byte budget. The store stays
/// under 110 MiB.
struct Limits {
    max_executions: usize,
    /// Expected values have no size cap, so they get their own budget. See
    /// [`expected_value_bytes`].
    max_expected_value_bytes: usize,
}

/// Each request stays for at most [`REQUEST_EXPIRATION_BLOCKS`] blocks. Allows 50 new requests
/// per block.
const MAX_EXECUTIONS: usize = 10_000;
const MAX_EXPECTED_VALUE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct State {
    requests: HashMap<ReadRpcId, TrackedRequest>,
    responses: HashMap<YieldId, Vec<IndexedBlock>>,
    highest_height: BlockHeight,
    execution_count: usize,
    expected_value_bytes: usize,
    last_sequence: u64,
}

struct TrackedRequest {
    executions: Vec<Execution>,
    inspected_at_finality: bool,
    latest_inspection: LatestInspection,
    /// Sequence number of [`Self::latest_inspection`], or of entry creation before any
    /// inspection finishes. Earlier inspections do not update this entry.
    latest_sequence: u64,
    /// Sequence number of entry creation. Tickets issued before an eviction have smaller sequence
    /// numbers and do not change the count of inspections in flight.
    created_sequence: u64,
    inspections_in_flight: usize,
}

struct Execution {
    request: Arc<ReadRpcRequest>,
    block: IndexedBlock,
    expected_value_bytes: usize,
}

#[derive(Clone)]
struct IndexedBlock {
    hash: CryptoHash,
    status: BlockStatusHandle,
}

/// Node outcome of a request. Among finished inspections, the one that started last wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LatestInspection {
    /// No inspection has finished yet.
    Pending,
    /// The latest inspection was inconclusive, or the node cannot inspect the request.
    NoConclusiveOutcome,
    Conclusive(ConclusiveOutcome),
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct ReadRpcBlockUpdate {
    pub(crate) block_hash: CryptoHash,
    pub(crate) block_height: BlockHeight,
    pub(crate) block_status: BlockStatusHandle,
    pub(crate) requests: Vec<ReadRpcRequest>,
    pub(crate) responses: Vec<YieldId>,
}

impl OpenReadRpcRequests {
    pub(crate) fn new() -> Self {
        Self::with_limits(Limits {
            max_executions: MAX_EXECUTIONS,
            max_expected_value_bytes: MAX_EXPECTED_VALUE_BYTES,
        })
    }

    fn with_limits(limits: Limits) -> Self {
        Self {
            limits,
            shared: Arc::default(),
        }
    }

    /// Idempotent per block.
    pub(crate) fn notify_new_block(&self, update: ReadRpcBlockUpdate) {
        let ReadRpcBlockUpdate {
            block_hash,
            block_height,
            block_status,
            requests,
            responses,
        } = update;
        let block = IndexedBlock {
            hash: block_hash,
            status: block_status,
        };
        let executions: Vec<Execution> = requests
            .into_iter()
            .map(|request| Execution {
                expected_value_bytes: expected_value_bytes(&request.expected_values),
                request: Arc::new(request),
                block: block.clone(),
            })
            .collect();
        let admissions: Admissions = {
            let mut state = self.state();
            state.highest_height = state.highest_height.max(block_height);
            let admissions = executions
                .into_iter()
                .map(|execution| state.add_execution(execution, &self.limits))
                .collect();
            for yield_id in responses {
                state.add_response(yield_id, &block);
            }
            state.drop_settled();
            admissions
        };
        self.shared.updates.send_replace(());
        if admissions.refused > 0 || admissions.evicted > 0 {
            tracing::warn!(
                target: "mpc",
                refused = admissions.refused,
                evicted = admissions.evicted,
                "open read_rpc request store reached its memory limit",
            );
        }
    }

    /// Issues an [`InspectionTicket`] for up to `max` uninspected open requests from final
    /// blocks, oldest first.
    pub(crate) fn take_final_uninspected(&self, max: usize) -> Vec<InspectionTicket> {
        if max == 0 {
            return Vec::new();
        }
        let mut state = self.state();
        let mut candidates: Vec<(BlockHeight, ReadRpcId)> = state
            .requests
            .iter()
            .filter(|(_, tracked)| !tracked.inspected_at_finality)
            .filter_map(|(id, tracked)| {
                tracked
                    .executions
                    .iter()
                    .find(|execution| {
                        execution.is_open(&state.responses)
                            && execution.block.status.is_final() == Some(true)
                    })
                    .map(|execution| (execution.request.request_block_height, *id))
            })
            .collect();
        candidates.sort_unstable();
        candidates
            .into_iter()
            .take(max)
            .filter_map(|(_, id)| {
                let tracked = state.requests.get_mut(&id)?;
                tracked.inspected_at_finality = true;
                self.issue_ticket(&mut state, id)
            })
            .collect()
    }

    pub(crate) fn open_request(&self, id: ReadRpcId) -> Option<Arc<ReadRpcRequest>> {
        let state = self.state();
        state
            .requests
            .get(&id)?
            .executions
            .iter()
            .find(|execution| execution.is_open(&state.responses))
            .map(|execution| execution.request.clone())
    }

    /// Returns `None` if the store does not track `id`.
    pub(crate) fn start_inspection(&self, id: ReadRpcId) -> Option<InspectionTicket> {
        self.issue_ticket(&mut self.state(), id)
    }

    fn issue_ticket(&self, state: &mut State, id: ReadRpcId) -> Option<InspectionTicket> {
        let sequence = state.next_sequence();
        let tracked = state.requests.get_mut(&id)?;
        tracked.inspections_in_flight = tracked.inspections_in_flight.saturating_add(1);
        Some(InspectionTicket {
            shared: self.shared.clone(),
            id,
            sequence,
        })
    }

    /// Passing `None` records [`LatestInspection::NoConclusiveOutcome`].
    pub(crate) fn finish_inspection(
        &self,
        ticket: InspectionTicket,
        outcome: Option<ConclusiveOutcome>,
    ) {
        let mut state = self.state();
        if let Some(tracked) = state.requests.get_mut(&ticket.id)
            && ticket.sequence > tracked.latest_sequence
        {
            tracked.latest_sequence = ticket.sequence;
            tracked.latest_inspection = outcome.map_or(
                LatestInspection::NoConclusiveOutcome,
                LatestInspection::Conclusive,
            );
        }
        drop(state);
        drop(ticket);
    }

    pub(crate) fn latest_inspection(&self, id: ReadRpcId) -> Option<LatestInspection> {
        let state = self.state();
        let tracked = state.requests.get(&id)?;
        tracked
            .executions
            .iter()
            .any(|execution| execution.is_open(&state.responses))
            .then_some(tracked.latest_inspection)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.shared.state()
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Admissions {
    refused: usize,
    evicted: usize,
}

enum Admission {
    Added { evicted: usize },
    Known,
    Refused,
}

impl FromIterator<Admission> for Admissions {
    fn from_iter<I: IntoIterator<Item = Admission>>(admissions: I) -> Self {
        admissions
            .into_iter()
            .fold(Self::default(), |counts, admission| match admission {
                Admission::Added { evicted } => Self {
                    evicted: counts.evicted.saturating_add(evicted),
                    ..counts
                },
                Admission::Known => counts,
                Admission::Refused => Self {
                    refused: counts.refused.saturating_add(1),
                    ..counts
                },
            })
    }
}

impl State {
    fn next_sequence(&mut self) -> u64 {
        self.last_sequence = self.last_sequence.saturating_add(1);
        self.last_sequence
    }

    fn add_execution(&mut self, execution: Execution, limits: &Limits) -> Admission {
        let known = self
            .requests
            .get(&execution.request.id)
            .is_some_and(|tracked| {
                tracked
                    .executions
                    .iter()
                    .any(|known| known.block.hash == execution.block.hash)
            });
        if known {
            return Admission::Known;
        }
        if self.execution_count >= limits.max_executions {
            return Admission::Refused;
        }
        let Some(evicted) = self.make_room(execution.expected_value_bytes, limits) else {
            return Admission::Refused;
        };
        let sequence = self.next_sequence();
        self.execution_count = self.execution_count.saturating_add(1);
        self.expected_value_bytes = self
            .expected_value_bytes
            .saturating_add(execution.expected_value_bytes);
        self.requests
            .entry(execution.request.id)
            .or_insert_with(|| TrackedRequest {
                executions: Vec::new(),
                inspected_at_finality: false,
                latest_inspection: LatestInspection::Pending,
                latest_sequence: sequence,
                created_sequence: sequence,
                inspections_in_flight: 0,
            })
            .executions
            .push(execution);
        Admission::Added { evicted }
    }

    /// Returns 0 if `bytes` already fit. Otherwise checks the execution with the most expected
    /// value bytes. If that execution has more than `bytes` and removing it frees enough space,
    /// evicts it and returns the evicted count. If not, leaves the store unchanged and returns
    /// [`None`].
    fn make_room(&mut self, bytes: usize, limits: &Limits) -> Option<usize> {
        let excess = self
            .expected_value_bytes
            .saturating_add(bytes)
            .saturating_sub(limits.max_expected_value_bytes);
        if excess == 0 {
            return Some(0);
        }
        let (size, id, block_hash) = self
            .requests
            .iter()
            .flat_map(|(id, tracked)| {
                tracked.executions.iter().map(move |execution| {
                    (execution.expected_value_bytes, *id, execution.block.hash)
                })
            })
            .filter(|(size, _, _)| *size > bytes)
            .max_by_key(|(size, id, block_hash)| (*size, Reverse(*id), Reverse(*block_hash)))?;
        if size < excess {
            return None;
        }
        if let Some(tracked) = self.requests.get_mut(&id) {
            tracked
                .executions
                .retain(|execution| execution.block.hash != block_hash);
            if tracked.executions.is_empty() {
                self.requests.remove(&id);
            }
        }
        self.execution_count = self.execution_count.saturating_sub(1);
        self.expected_value_bytes = self.expected_value_bytes.saturating_sub(size);
        Some(1)
    }

    fn add_response(&mut self, yield_id: YieldId, block: &IndexedBlock) {
        let tracked_yield = self
            .requests
            .values()
            .flat_map(|tracked| &tracked.executions)
            .any(|execution| execution.request.yield_id == yield_id);
        if !tracked_yield {
            return;
        }
        let blocks = self.responses.entry(yield_id).or_default();
        if !blocks.iter().any(|known| known.hash == block.hash) {
            blocks.push(block.clone());
        }
    }

    fn drop_settled(&mut self) {
        let highest_height = self.highest_height;
        for blocks in self.responses.values_mut() {
            blocks.retain(|block| block.status.is_canonical().is_some());
        }
        let responses = &self.responses;
        for tracked in self.requests.values_mut() {
            tracked
                .executions
                .retain(|execution| !execution.is_settled(responses, highest_height));
        }
        self.requests
            .retain(|_, tracked| !tracked.executions.is_empty());

        let executions = || {
            self.requests
                .values()
                .flat_map(|tracked| &tracked.executions)
        };
        let tracked_yields: HashSet<YieldId> = executions()
            .map(|execution| execution.request.yield_id)
            .collect();
        self.execution_count = executions().count();
        self.expected_value_bytes = executions()
            .map(|execution| execution.expected_value_bytes)
            .fold(0, usize::saturating_add);
        self.responses
            .retain(|yield_id, blocks| !blocks.is_empty() && tracked_yields.contains(yield_id));
    }
}

/// Uses Borsh length to approximate heap memory owned by each [`ExtractedValue`].
fn expected_value_bytes(values: &[ExtractedValue]) -> usize {
    let borsh_bytes = borsh::object_length(values).unwrap_or(usize::MAX);
    values
        .len()
        .saturating_mul(size_of::<ExtractedValue>())
        .saturating_add(borsh_bytes)
}

impl Execution {
    fn is_open(&self, responses: &HashMap<YieldId, Vec<IndexedBlock>>) -> bool {
        self.block.status.is_canonical() == Some(true)
            && !self
                .response_blocks(responses)
                .any(|block| block.status.is_canonical() == Some(true))
    }

    /// True once the execution can never be open again.
    fn is_settled(
        &self,
        responses: &HashMap<YieldId, Vec<IndexedBlock>>,
        highest_height: BlockHeight,
    ) -> bool {
        let pruned = self.block.status.is_canonical().is_none();
        let expired = self
            .request
            .request_block_height
            .saturating_add(REQUEST_EXPIRATION_BLOCKS)
            <= highest_height;
        let finally_answered = self
            .response_blocks(responses)
            .any(|block| block.status.is_final() == Some(true));
        pruned || expired || finally_answered
    }

    fn response_blocks<'responses>(
        &self,
        responses: &'responses HashMap<YieldId, Vec<IndexedBlock>>,
    ) -> impl Iterator<Item = &'responses IndexedBlock> {
        responses.get(&self.request.yield_id).into_iter().flatten()
    }
}

mod waits;

pub(crate) use waits::MAX_WAIT_FOR_INSPECTION;

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
