use std::collections::HashMap;
use std::sync::Arc;

use near_indexer_primitives::CryptoHash;

use super::*;
use crate::network::testing::{self, TestMeshTransportSender};
use crate::network::wire_format::{MpcMessageKind, Packet};
use crate::primitives::UniqueId;
use crate::protocol_version::CURRENT_PROTOCOL_VERSION;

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
