use std::collections::HashMap;
use std::sync::Arc;

use foreign_chain_inspector::ConclusiveOutcome;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::IsHigh;
use k256::{FieldBytes, ProjectivePoint, Scalar, U256};
use near_indexer_primitives::CryptoHash;
use rstest::rstest;
use tokio::sync::mpsc::{self, error::TryRecvError};

use super::*;
use crate::network::testing::{self, TestMeshTransportSender};
use crate::network::wire_format::{MpcMessageKind, Packet};
use crate::primitives::UniqueId;
use crate::protocol_version::CURRENT_PROTOCOL_VERSION;
use crate::providers::verify_foreign_tx::FOREIGN_CHAIN_INSPECTION_TIMEOUT;
use crate::providers::verify_foreign_tx::read_rpc::testing::{
    self as read_rpc_testing, FakeInspector, Inspection, TestChain,
};
use crate::tests::common::MockTransactionSender;

struct Leader {
    request: ReadRpcRequest,
    open_requests: OpenReadRpcRequests,
    inspector: FakeInspector,
    computation: FakeComputation,
    progress: Mutex<ComputationProgress<ReadRpcRespondArgs>>,
    tx_sender: MockTransactionSender,
    submitted: mpsc::Receiver<ChainSendTransactionRequest>,
    chain: TestChain,
}

impl Leader {
    fn new(
        latest_inspection: LatestInspection,
        inspection: Inspection,
        computation: FakeComputation,
    ) -> Self {
        let mut chain = TestChain::new();
        let open_requests = OpenReadRpcRequests::new();
        let indexed = read_rpc_testing::read_rpc_request(1, 1, "a");
        let id = indexed.id;
        open_requests.notify_new_block(chain.extend(vec![indexed], vec![]));
        let request = open_requests.open_request(id).unwrap().as_ref().clone();
        let finish_inspection = |outcome| {
            let ticket = open_requests.start_inspection(id).unwrap();
            open_requests.finish_inspection(ticket, outcome);
        };
        match latest_inspection {
            LatestInspection::Pending => {}
            LatestInspection::NoConclusiveOutcome => finish_inspection(None),
            LatestInspection::Conclusive(outcome) => finish_inspection(Some(outcome)),
        }
        let (transaction_sender, submitted) = mpsc::channel(1);
        Self {
            request,
            open_requests,
            inspector: FakeInspector::new(inspection),
            computation,
            progress: Mutex::new(ComputationProgress::default()),
            tx_sender: MockTransactionSender { transaction_sender },
            submitted,
            chain,
        }
    }

    async fn lead(&self) -> anyhow::Result<()> {
        lead_read_rpc(
            &self.inspector,
            &self.open_requests,
            &self.computation,
            &self.progress,
            self.request.id,
            &self.tx_sender,
            &Clock::real(),
        )
        .await
    }
}

struct FakeComputation {
    public_key: VerifyingKey,
    started_outcomes: Mutex<Vec<dtos::ReadRpcOutcome>>,
}

const SIGNER_SECRET: u64 = 11;

impl ComputeReadRpcSignature for FakeComputation {
    async fn compute_read_rpc_signature(
        &self,
        _request: &ReadRpcRequest,
        outcome: dtos::ReadRpcOutcome,
        sign_request: SignatureRequest,
    ) -> anyhow::Result<(Signature, VerifyingKey)> {
        lock(&self.started_outcomes).push(outcome);
        let payload_hash = sign_request
            .payload
            .as_ecdsa()
            .context("no ECDSA payload")?;
        Ok((sign(SIGNER_SECRET, payload_hash), self.public_key))
    }
}

impl FakeComputation {
    fn reporting_public_key_of(secret: u64) -> Self {
        Self {
            public_key: public_key_of(secret),
            started_outcomes: Mutex::new(Vec::new()),
        }
    }

    fn started_outcomes(&self) -> Vec<dtos::ReadRpcOutcome> {
        lock(&self.started_outcomes).clone()
    }
}

fn public_key_of(secret: u64) -> VerifyingKey {
    VerifyingKey::new(ProjectivePoint::GENERATOR * Scalar::from(secret))
}

fn sign(secret: u64, payload_hash: &[u8; 32]) -> Signature {
    let nonce = Scalar::from(7u64);
    let big_r = (ProjectivePoint::GENERATOR * nonce).to_affine();
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&big_r.x());
    let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*payload_hash));
    let s = nonce.invert().unwrap() * (z + r * Scalar::from(secret));
    let s = if bool::from(s.is_high()) { -s } else { s };
    Signature { big_r, s }
}

#[rstest]
#[case::inspected_at_finality(
    LatestInspection::Conclusive(ConclusiveOutcome::Negative),
    Inspection::Finds(NodeOutcome::Verified),
    dtos::ReadRpcOutcome::Negative {},
    0
)]
#[case::no_inspection_yet(
    LatestInspection::Pending,
    Inspection::Finds(NodeOutcome::Verified),
    dtos::ReadRpcOutcome::Verified {},
    1
)]
#[case::no_conclusive_outcome(
    LatestInspection::NoConclusiveOutcome,
    Inspection::Finds(NodeOutcome::Inconclusive),
    dtos::ReadRpcOutcome::Inconclusive {},
    1
)]
#[tokio::test]
async fn lead_read_rpc__should_start_for_the_outcome_it_found(
    #[case] latest_inspection: LatestInspection,
    #[case] inspection: Inspection,
    #[case] expected: dtos::ReadRpcOutcome,
    #[case] expected_inspections: usize,
) {
    // Given
    let leader = Leader::new(
        latest_inspection,
        inspection,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );

    // When
    leader.lead().await.unwrap();

    // Then
    assert_eq!(leader.computation.started_outcomes(), vec![expected]);
    assert_eq!(leader.inspector.calls(), expected_inspections);
}

#[rstest]
#[case::at_once(Duration::ZERO)]
#[case::after_the_fan_out_timeout(FOREIGN_CHAIN_INSPECTION_TIMEOUT + Duration::from_millis(500))]
#[tokio::test(start_paused = true)]
async fn lead_read_rpc__should_reuse_the_inspection_at_finality_in_flight(
    #[case] inspection_time: Duration,
) {
    // Given
    let leader = Leader::new(
        LatestInspection::Pending,
        Inspection::Finds(NodeOutcome::Negative),
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );
    let in_flight = leader
        .open_requests
        .start_inspection(leader.request.id)
        .unwrap();

    // When
    let (result, ()) = tokio::join!(leader.lead(), async {
        time::sleep(inspection_time).await;
        leader
            .open_requests
            .finish_inspection(in_flight, Some(ConclusiveOutcome::Verified));
    });

    // Then
    result.unwrap();
    assert_eq!(leader.inspector.calls(), 0);
    assert_eq!(
        leader.computation.started_outcomes(),
        vec![dtos::ReadRpcOutcome::Verified {}]
    );
}

#[rstest]
#[case::no_inspection_yet(LatestInspection::Pending)]
#[case::no_conclusive_outcome(LatestInspection::NoConclusiveOutcome)]
#[tokio::test]
async fn lead_read_rpc__should_never_lead_when_it_cannot_inspect(
    #[case] latest_inspection: LatestInspection,
) {
    // Given
    let mut leader = Leader::new(
        latest_inspection,
        Inspection::CannotInspect,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );

    // When
    let result = leader.lead().await;

    // Then
    result.unwrap_err();
    assert_eq!(
        (
            leader.inspector.calls(),
            leader.computation.started_outcomes(),
            leader.submitted.try_recv().err(),
        ),
        (1, vec![], Some(TryRecvError::Empty))
    );
}

#[tokio::test]
async fn lead_read_rpc__should_submit_the_yield_id_outcome_and_signature() {
    // Given
    let mut leader = Leader::new(
        LatestInspection::Conclusive(ConclusiveOutcome::Verified),
        Inspection::CannotInspect,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );
    let outcome = dtos::ReadRpcOutcome::Verified {};
    let message = sign_request::build_read_rpc_sign_request(&leader.request, outcome).unwrap();
    let payload_hash = message.payload.as_ecdsa().unwrap();
    let signature = sign(SIGNER_SECRET, payload_hash);
    let recovery_id = signature
        .recovery_id(
            &public_key_of(SIGNER_SECRET).to_element().to_affine(),
            payload_hash,
        )
        .unwrap();
    let expected = ReadRpcRespondArgs::new(
        leader.request.yield_id,
        outcome,
        dtos::SignatureResponse::Secp256k1(dtos::K256Signature {
            big_r: dtos::K256AffinePoint::from(signature.big_r),
            s: dtos::K256Scalar::from(signature.s),
            recovery_id: recovery_id.to_byte(),
        }),
    );

    // When
    leader.lead().await.unwrap();

    // Then
    let Ok(ChainSendTransactionRequest::ReadRpcRespond(response)) = leader.submitted.try_recv()
    else {
        panic!("the leader did not submit a read_rpc response");
    };
    assert_eq!(
        serde_json::to_value(response).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[tokio::test]
async fn lead_read_rpc__should_resubmit_the_earlier_response_without_a_new_computation() {
    // Given
    let mut leader = Leader::new(
        LatestInspection::Conclusive(ConclusiveOutcome::Verified),
        Inspection::CannotInspect,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );
    leader.lead().await.unwrap();
    let first = leader.submitted.try_recv().unwrap();

    // When
    leader.lead().await.unwrap();

    // Then
    let second = leader.submitted.try_recv().unwrap();
    assert_eq!(
        (
            serde_json::to_value(second).unwrap(),
            leader.computation.started_outcomes(),
        ),
        (
            serde_json::to_value(first).unwrap(),
            vec![dtos::ReadRpcOutcome::Verified {}]
        )
    );
}

#[tokio::test]
async fn lead_read_rpc__should_not_submit_once_a_response_has_landed() {
    // Given
    let mut leader = Leader::new(
        LatestInspection::Conclusive(ConclusiveOutcome::Verified),
        Inspection::CannotInspect,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET),
    );
    leader.lead().await.unwrap();
    leader.submitted.try_recv().unwrap();
    let response_block = leader.chain.extend(vec![], vec![leader.request.yield_id]);
    leader.open_requests.notify_new_block(response_block);

    // When
    let result = leader.lead().await;

    // Then
    result.unwrap_err();
    assert_eq!(
        (
            leader.computation.started_outcomes(),
            leader.submitted.try_recv().err(),
        ),
        (
            vec![dtos::ReadRpcOutcome::Verified {}],
            Some(TryRecvError::Empty)
        )
    );
}

#[tokio::test]
async fn lead_read_rpc__should_not_submit_a_signature_that_fails_verification() {
    // Given
    let mut leader = Leader::new(
        LatestInspection::Conclusive(ConclusiveOutcome::Verified),
        Inspection::CannotInspect,
        FakeComputation::reporting_public_key_of(SIGNER_SECRET + 1),
    );

    // When
    let result = leader.lead().await;

    // Then
    result.unwrap_err();
    assert_eq!(
        (
            leader.computation.started_outcomes(),
            leader.submitted.try_recv().err(),
        ),
        (
            vec![dtos::ReadRpcOutcome::Verified {}],
            Some(TryRecvError::Empty)
        )
    );
}

struct FakeAssetStore {
    owner: ParticipantId,
    participants: Option<Vec<ParticipantId>>,
}

impl TakeOwnedAsset for FakeAssetStore {
    type Asset = Vec<ParticipantId>;

    async fn take_owned_asset(&self, mut eligible: Vec<ParticipantId>) -> (UniqueId, Self::Asset) {
        eligible.sort();
        let asset = self.participants.clone().unwrap_or(eligible);
        (UniqueId::new(self.owner, 1, 0), asset)
    }

    fn participants(asset: &Self::Asset) -> Vec<ParticipantId> {
        asset.clone()
    }
}

struct MixedVersionPeers {
    me: ParticipantId,
    older_peer: ParticipantId,
    current_peer: ParticipantId,
    client: Arc<MeshNetworkClient>,
    transport: Arc<TestMeshTransportSender>,
}

fn mixed_version_peers() -> MixedVersionPeers {
    let [me, older_peer, current_peer, unknown_peer] = [1, 2, 3, 4].map(ParticipantId::from_raw);
    let versions = HashMap::from([
        (me, CURRENT_PROTOCOL_VERSION),
        (older_peer, NetworkProtocolVersion::Oct2026),
        (current_peer, NetworkProtocolVersion::Dec2026),
    ]);
    let participants = vec![me, older_peer, current_peer, unknown_peer];
    let (client, transport) = testing::new_test_client_with_versions(participants, me, versions);
    MixedVersionPeers {
        me,
        older_peer,
        current_peer,
        client,
        transport,
    }
}

async fn start(
    peers: &MixedVersionPeers,
    store: &FakeAssetStore,
) -> anyhow::Result<(NetworkTaskChannel, Vec<ParticipantId>)> {
    let chain_supporters = peers.client.all_participant_ids().into_iter().collect();
    start_read_rpc_computation(
        &peers.client,
        store,
        &chain_supporters,
        StartParameters {
            id: CryptoHash([1; 32]),
            outcome: dtos::ReadRpcOutcome::Verified {},
            attempt_timeout: Duration::from_secs(1),
        },
    )
    .await
}

fn start_recipients(transport: &TestMeshTransportSender) -> Vec<ParticipantId> {
    transport
        .take_packets_sent()
        .into_iter()
        .filter_map(|(recipient, packet)| match packet {
            Packet::MpcMessage(message) => {
                matches!(message.kind, MpcMessageKind::Start(_)).then_some(recipient)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn start_read_rpc_computation__should_never_send_a_start_to_a_peer_below_dec2026() {
    // Given
    let peers = mixed_version_peers();
    let store = FakeAssetStore {
        owner: peers.me,
        participants: None,
    };

    // When
    let (_channel, asset) = start(&peers, &store).await.unwrap();

    // Then
    assert_eq!(asset, vec![peers.me, peers.current_peer]);
    assert_eq!(start_recipients(&peers.transport), vec![peers.current_peer]);
}

#[tokio::test]
async fn start_read_rpc_computation__should_send_no_start_when_the_asset_holds_a_peer_below_dec2026()
 {
    // Given
    let peers = mixed_version_peers();
    let store = FakeAssetStore {
        owner: peers.me,
        participants: Some(vec![peers.me, peers.current_peer, peers.older_peer]),
    };

    // When
    let result = start(&peers, &store).await;

    // Then
    result.map(|_| ()).unwrap_err();
    assert_eq!(start_recipients(&peers.transport), vec![]);
}
