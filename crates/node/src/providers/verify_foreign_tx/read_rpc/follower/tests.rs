use rstest::rstest;
use tokio::sync::Semaphore;

use super::*;
use crate::providers::verify_foreign_tx::FOREIGN_CHAIN_INSPECTION_TIMEOUT;
use crate::providers::verify_foreign_tx::read_rpc::node_outcome::NodeOutcome;
use crate::providers::verify_foreign_tx::read_rpc::testing::{self, FakeInspector, Inspection};
use setup::{Followed, NOT_OPEN, Setup};

mod setup;

#[rstest]
#[case::kept_verified(
    Some(NodeOutcome::Verified),
    ReadRpcOutcome::Verified {},
    Inspection::CannotInspect,
    0
)]
#[case::kept_negative(
    Some(NodeOutcome::Negative),
    ReadRpcOutcome::Negative {},
    Inspection::CannotInspect,
    0
)]
#[case::no_kept_outcome(
    None,
    ReadRpcOutcome::Verified {},
    Inspection::Finds(NodeOutcome::Verified),
    1
)]
#[case::other_kept_outcome(
    Some(NodeOutcome::Negative),
    ReadRpcOutcome::Verified {},
    Inspection::Finds(NodeOutcome::Verified),
    1
)]
#[case::inconclusive(
    Some(NodeOutcome::Inconclusive),
    ReadRpcOutcome::Inconclusive {},
    Inspection::Finds(NodeOutcome::Inconclusive),
    1
)]
#[case::inconclusive_after_a_conclusive_outcome(
    Some(NodeOutcome::Verified),
    ReadRpcOutcome::Inconclusive {},
    Inspection::Finds(NodeOutcome::Inconclusive),
    1
)]
#[tokio::test]
async fn follow_read_rpc__should_sign_when_the_outcome_matches(
    #[case] kept: Option<NodeOutcome>,
    #[case] outcome: ReadRpcOutcome,
    #[case] inspection: Inspection,
    #[case] expected_inspections: usize,
) {
    // Given
    let setup = Setup::new(outcome);
    setup.keep_outcome(kept).await;
    let inspector = FakeInspector::new(inspection);

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (followed, inspector.calls()),
        (setup.accepted(), expected_inspections)
    );
}

#[rstest]
#[case::other_conclusive_outcome(
    Some(NodeOutcome::Negative),
    ReadRpcOutcome::Verified {},
    Inspection::Finds(NodeOutcome::Negative),
    "this node found Negative but the Start is for Verified"
)]
#[case::conclusive_outcome_for_an_inconclusive_start(
    None,
    ReadRpcOutcome::Inconclusive {},
    Inspection::Finds(NodeOutcome::Verified),
    "this node found Verified but the Start is for Inconclusive"
)]
#[case::inconclusive_outcome_for_a_conclusive_start(
    Some(NodeOutcome::Verified),
    ReadRpcOutcome::Negative {},
    Inspection::Finds(NodeOutcome::Inconclusive),
    "this node found Inconclusive but the Start is for Negative"
)]
#[case::cannot_inspect(
    None,
    ReadRpcOutcome::Verified {},
    Inspection::CannotInspect,
    "Ethereum is not configured on this node"
)]
#[case::cannot_inspect_for_an_inconclusive_start(
    None,
    ReadRpcOutcome::Inconclusive {},
    Inspection::CannotInspect,
    "Ethereum is not configured on this node"
)]
#[tokio::test]
async fn follow_read_rpc__should_inspect_once_more_then_abort_on_a_mismatch(
    #[case] kept: Option<NodeOutcome>,
    #[case] outcome: ReadRpcOutcome,
    #[case] inspection: Inspection,
    #[case] reason: &str,
) {
    // Given
    let setup = Setup::new(outcome);
    setup.keep_outcome(kept).await;
    let inspector = FakeInspector::new(inspection);

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (followed, inspector.calls()),
        (Followed::Refused(reason.to_string()), 1)
    );
}

#[rstest]
#[case::request_not_indexed(setup::forget_the_request)]
#[case::request_answered(setup::answer_the_request)]
#[case::request_expired(setup::expire_the_request)]
#[tokio::test(start_paused = true)]
async fn follow_read_rpc__should_time_out_when_the_request_is_not_open(
    #[case] change: fn(&mut Setup),
) {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    change(&mut setup);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (followed, inspector.calls(), setup.share_kept()),
        (Followed::TimedOut, 0, true)
    );
}

#[rstest]
#[case::sender_without_chain_support(
    setup::drop_the_sender_from_chain_supporters,
    "participant 1 does not support Ethereum in the contract",
    true
)]
#[case::asset_of_another_owner(
    setup::start_with_an_asset_of_another_owner,
    "UniqueId UniqueId(3, 1, 0) belongs to participant 3, expected 1",
    true
)]
#[case::more_participants_than_the_threshold(
    setup::start_with_more_participants_than_the_threshold,
    "CaitSith participant count (4) does not match domain threshold t=3",
    true
)]
#[case::duplicate_participant(
    setup::start_with_a_duplicate_participant,
    "the Start lists a duplicate participant",
    true
)]
#[case::participant_outside_the_asset(
    setup::start_with_another_participant,
    "the Start lists {1, 2, 4} but the asset belongs to {1, 2, 3}",
    false
)]
#[case::not_a_borrower(
    setup::start_with_an_asset_this_node_has_no_share_of,
    "Unowned triple_v2 not found in the database: UniqueId(1, 3, 0)",
    false
)]
#[tokio::test]
async fn follow_read_rpc__should_refuse_before_calling_a_provider(
    #[case] change: fn(&mut Setup),
    #[case] reason: &str,
    #[case] share_kept: bool,
) {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    change(&mut setup);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (followed, inspector.calls(), setup.share_kept()),
        (Followed::Refused(reason.to_string()), 0, share_kept)
    );
}

#[tokio::test]
async fn follow_read_rpc__should_use_up_its_asset_share_when_it_aborts() {
    // Given
    let setup = Setup::new(ReadRpcOutcome::Verified {});
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Negative));

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    let reason = "this node found Negative but the Start is for Verified";
    assert_eq!(
        (followed, setup.share_kept()),
        (Followed::Refused(reason.to_string()), false)
    );
}

#[tokio::test]
async fn follow_read_rpc__should_wait_for_an_unindexed_request() {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    let request = testing::read_rpc_request(2, 2, "0x01");
    setup.start.id = request.id;
    let block = setup.chain.extend(vec![request], vec![]);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let (followed, ()) = tokio::join!(setup.follow(&inspector), async {
        setup.open_requests.notify_new_block(block);
    });

    // Then
    assert_eq!((followed, inspector.calls()), (setup.accepted(), 1));
}

#[rstest]
#[case::matching_outcome(Some(ConclusiveOutcome::Verified), 0)]
#[case::no_conclusive_outcome(None, 1)]
#[tokio::test]
async fn follow_read_rpc__should_wait_for_an_inspection_in_flight(
    #[case] finished: Option<ConclusiveOutcome>,
    #[case] expected_inspections: usize,
) {
    // Given
    let setup = Setup::new(ReadRpcOutcome::Verified {});
    let ticket = setup
        .open_requests
        .start_inspection(setup.start.id)
        .unwrap();
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let (followed, ()) = tokio::join!(setup.follow(&inspector), async {
        setup.open_requests.finish_inspection(ticket, finished);
    });

    // Then
    assert_eq!(
        (followed, inspector.calls()),
        (setup.accepted(), expected_inspections)
    );
}

#[tokio::test]
async fn follow_read_rpc__should_wait_for_a_finality_inspection() {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    setup.make_final();
    let permits = Arc::new(Semaphore::new(1));
    let at_finality = inspection::inspections_at_finality(&setup.open_requests, &permits)
        .pop()
        .unwrap();
    let finality_inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let (followed, ()) = tokio::join!(
        setup.follow(&inspector),
        inspection::inspect_at_finality(&finality_inspector, &setup.open_requests, at_finality)
    );

    // Then
    assert_eq!((followed, inspector.calls()), (setup.accepted(), 0));
}

#[tokio::test(start_paused = true)]
async fn follow_read_rpc__should_inspect_immediately_when_no_permit_is_free() {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    setup.make_final();
    let permits = Arc::new(Semaphore::new(0));
    let taken = inspection::inspections_at_finality(&setup.open_requests, &permits).len();
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));
    let started = Instant::now();

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (taken, followed, inspector.calls(), started.elapsed()),
        (0, setup.accepted(), 1, Duration::ZERO)
    );
}

#[tokio::test(start_paused = true)]
async fn follow_read_rpc__should_refuse_when_the_request_is_answered_during_a_wait() {
    // Given
    let mut setup = Setup::new(ReadRpcOutcome::Verified {});
    let _running = setup
        .open_requests
        .start_inspection(setup.start.id)
        .unwrap();
    let yield_id = setup.indexed_request().yield_id;
    let answer = setup.chain.extend(vec![], vec![yield_id]);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));
    let started = Instant::now();

    // When
    let (followed, ()) = tokio::join!(setup.follow(&inspector), async {
        setup.open_requests.notify_new_block(answer);
    });

    // Then
    assert_eq!(
        (followed, inspector.calls(), started.elapsed()),
        (Followed::Refused(NOT_OPEN.to_string()), 0, Duration::ZERO)
    );
}

#[tokio::test(start_paused = true)]
async fn follow_read_rpc__should_inspect_when_an_inspection_in_flight_does_not_finish() {
    // Given
    let setup = Setup::new(ReadRpcOutcome::Verified {});
    let _never_finishes = setup.open_requests.start_inspection(setup.start.id);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));
    let started = Instant::now();

    // When
    let followed = setup.follow(&inspector).await;

    // Then
    assert_eq!(
        (followed, inspector.calls(), started.elapsed()),
        (setup.accepted(), 1, MAX_WAIT_FOR_INSPECTION)
    );
}

#[tokio::test(start_paused = true)]
async fn follow_read_rpc__should_wait_for_an_inspection_that_ends_after_its_fan_out_timeout() {
    // Given
    let setup = Setup::new(ReadRpcOutcome::Verified {});
    let ticket = setup
        .open_requests
        .start_inspection(setup.start.id)
        .unwrap();
    let finishes_after = FOREIGN_CHAIN_INSPECTION_TIMEOUT + Duration::from_millis(500);
    let inspector = FakeInspector::new(Inspection::Finds(NodeOutcome::Verified));

    // When
    let (followed, ()) = tokio::join!(setup.follow(&inspector), async {
        tokio::time::sleep(finishes_after).await;
        let verified = Some(ConclusiveOutcome::Verified);
        setup.open_requests.finish_inspection(ticket, verified);
    });

    // Then
    assert_eq!((followed, inspector.calls()), (setup.accepted(), 0));
}
