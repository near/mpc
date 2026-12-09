use rstest::rstest;

use super::*;
use crate::providers::verify_foreign_tx::read_rpc::node_outcome::NodeOutcome;
use crate::providers::verify_foreign_tx::read_rpc::testing::{FakeInspector, Inspection};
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
#[tokio::test]
async fn follow_read_rpc__should_refuse_when_the_request_is_not_open(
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
        (Followed::Refused(NOT_OPEN.to_string()), 0, true)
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
