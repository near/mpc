use std::assert_matches;
use std::sync::atomic::{AtomicUsize, Ordering};

use foreign_chain_inspector::ConclusiveOutcome;
use near_mpc_contract_interface::types::YieldId;
use rstest::rstest;

use super::*;
use crate::providers::verify_foreign_tx::read_rpc::open_requests::LatestInspection;
use crate::providers::verify_foreign_tx::read_rpc::testing::{
    TestChain, read_rpc_id, read_rpc_request,
};
use crate::providers::verify_foreign_tx::sign::NoRpcQuorumError;

#[derive(Clone, Copy)]
enum Inspection {
    Finds(NodeOutcome),
    CannotInspect,
}

struct FakeInspector {
    inspection: Inspection,
    calls: AtomicUsize,
}

impl FakeInspector {
    fn new(inspection: Inspection) -> Self {
        Self {
            inspection,
            calls: AtomicUsize::new(0),
        }
    }
}

impl InspectReadRpc for FakeInspector {
    async fn inspect_read_rpc(
        &self,
        request: &ReadRpcRequest,
    ) -> Result<NodeOutcome, CannotInspect> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match self.inspection {
            Inspection::Finds(outcome) => Ok(outcome),
            Inspection::CannotInspect => Err(CannotInspect::NoRpcQuorum(
                NoRpcQuorumError::NotConfigured {
                    chain: request.request.chain(),
                },
            )),
        }
    }
}

fn open_requests_with(chain: &mut TestChain, request: &ReadRpcRequest) -> OpenReadRpcRequests {
    let open = OpenReadRpcRequests::new();
    open.notify_new_block(chain.extend(vec![request.clone()], vec![]));
    open
}

async fn inspect_in_turn(
    open: &OpenReadRpcRequests,
    request: &ReadRpcRequest,
    inspections: &[Inspection],
) {
    for inspection in inspections {
        let _ = inspect_and_keep_outcome(&FakeInspector::new(*inspection), open, request).await;
    }
}

#[rstest]
#[case::inconclusive(&[Inspection::Finds(NodeOutcome::Inconclusive)])]
#[case::inconclusive_after_verified(&[
    Inspection::Finds(NodeOutcome::Verified),
    Inspection::Finds(NodeOutcome::Inconclusive),
])]
#[case::cannot_inspect_after_negative(&[
    Inspection::Finds(NodeOutcome::Negative),
    Inspection::CannotInspect,
])]
#[tokio::test]
async fn open_read_rpc_requests__should_keep_no_outcome_after_an_inconclusive_inspection(
    #[case] inspections: &[Inspection],
) {
    // Given
    let mut chain = TestChain::new();
    let request = read_rpc_request(1, 1, "0x01");
    let open = open_requests_with(&mut chain, &request);

    // When
    inspect_in_turn(&open, &request, inspections).await;

    // Then
    assert_eq!(
        open.latest_inspection(request.id),
        Some(LatestInspection::NoConclusiveOutcome)
    );
}

#[rstest]
#[case::verified(&[Inspection::Finds(NodeOutcome::Verified)], ConclusiveOutcome::Verified)]
#[case::negative_after_verified(
    &[Inspection::Finds(NodeOutcome::Verified), Inspection::Finds(NodeOutcome::Negative)],
    ConclusiveOutcome::Negative,
)]
#[tokio::test]
async fn inspect_and_keep_outcome__should_store_outcome_when_latest_inspection_is_conclusive(
    #[case] inspections: &[Inspection],
    #[case] expected: ConclusiveOutcome,
) {
    // Given
    let mut chain = TestChain::new();
    let request = read_rpc_request(1, 1, "0x01");
    let open = open_requests_with(&mut chain, &request);

    // When
    inspect_in_turn(&open, &request, inspections).await;

    // Then
    assert_eq!(
        open.latest_inspection(request.id),
        Some(LatestInspection::Conclusive(expected))
    );
}

fn final_requests(chain: &mut TestChain, ids: &[u8]) -> OpenReadRpcRequests {
    let open = OpenReadRpcRequests::new();
    let requests = ids
        .iter()
        .map(|id| read_rpc_request(*id, *id, "0x01"))
        .collect();
    open.notify_new_block(chain.extend(requests, vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open
}

#[rstest]
#[case::open(vec![], 1)]
#[case::answered(vec![YieldId([1; 32])], 0)]
#[tokio::test]
async fn inspect_at_finality__should_inspect_only_an_open_request(
    #[case] responses: Vec<YieldId>,
    #[case] expected_calls: usize,
) {
    // Given
    let mut chain = TestChain::new();
    let open = final_requests(&mut chain, &[1]);
    let inspection = inspections_at_finality(&open, &Arc::new(Semaphore::new(1)))
        .pop()
        .unwrap();
    open.notify_new_block(chain.extend(vec![], responses));
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    inspect_at_finality(&inspector, &open, inspection).await;

    // Then
    assert_eq!(inspector.calls.load(Ordering::Relaxed), expected_calls);
}

#[test]
fn inspections_at_finality__should_return_one_inspection_per_free_permit() {
    // Given
    let mut chain = TestChain::new();
    let open = final_requests(&mut chain, &[1, 2]);
    let permits = Arc::new(Semaphore::new(1));
    let first = inspections_at_finality(&open, &permits);
    let while_busy = inspections_at_finality(&open, &permits).len();
    drop(first);

    // When
    let second = inspections_at_finality(&open, &permits);

    // Then
    assert_eq!(while_busy, 0);
    let ids: Vec<ReadRpcId> = second.iter().map(|inspection| inspection.id).collect();
    assert_eq!(ids, vec![read_rpc_id(2)]);
}

#[test]
fn inspections_at_finality__should_return_the_oldest_request_first() {
    // Given
    let open = OpenReadRpcRequests::new();
    let mut chain = TestChain::new();
    open.notify_new_block(chain.extend(vec![read_rpc_request(2, 2, "0x01")], vec![]));
    open.notify_new_block(chain.extend(vec![read_rpc_request(1, 1, "0x01")], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));
    open.notify_new_block(chain.extend(vec![], vec![]));

    // When
    let inspections = inspections_at_finality(&open, &Arc::new(Semaphore::new(1)));

    // Then
    let ids: Vec<ReadRpcId> = inspections.iter().map(|inspection| inspection.id).collect();
    assert_eq!(ids, vec![read_rpc_id(2)]);
}

#[tokio::test]
async fn read_rpc_inspector__should_not_inspect_a_chain_without_supporters() {
    // Given
    let inspectors = ForeignChainInspectors::build(&ForeignChainsConfig::default()).unwrap();
    let (_, supporters) = watch::channel(SupportersByForeignChain::default());
    let (_, whitelist) = watch::channel(ForeignChainWhitelist::default());
    let inspector = ReadRpcInspector {
        inspectors: &inspectors,
        foreign_chains: &ForeignChainsConfig::default(),
        supporters_by_foreign_chain: &supporters,
        foreign_chain_whitelist: &whitelist,
    };

    // When
    let result = inspector
        .inspect_read_rpc(&read_rpc_request(1, 1, "0x01"))
        .await;

    // Then
    assert_matches!(result, Err(CannotInspect::ChainNotAvailable(_)));
}
