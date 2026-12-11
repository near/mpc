use super::LeaderCandidateReader;
use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::network::liveness::testing::MockLivenessReader;
use crate::primitives::ParticipantId;
use near_mpc_contract_interface::types as dtos;
use std::collections::{BTreeMap, HashSet};
use tokio::sync::watch;

pub(super) const DOMAIN_ID: dtos::DomainId = dtos::DomainId(0);
pub(super) const ME: ParticipantId = ParticipantId::from_raw(0);
pub(super) const PEER: ParticipantId = ParticipantId::from_raw(1);
pub(super) const PEERS: [ParticipantId; 3] =
    [PEER, ParticipantId::from_raw(2), ParticipantId::from_raw(3)];
pub(super) const ALL_PARTICIPANTS: [ParticipantId; 4] = [ME, PEERS[0], PEERS[1], PEERS[2]];

pub(super) fn reader_connected_to(
    connected_peers: &[u32],
    supporters: watch::Receiver<SupportersByForeignChain>,
    quorum: u64,
) -> LeaderCandidateReader<MockLivenessReader> {
    let connected_peers: Vec<ParticipantId> = connected_peers
        .iter()
        .copied()
        .map(ParticipantId::from_raw)
        .collect();
    LeaderCandidateReader::new(
        ALL_PARTICIPANTS.to_vec(),
        MockLivenessReader::new(ME, &connected_peers),
        supporters,
        BTreeMap::from([(DOMAIN_ID, dtos::SigningThreshold::new(quorum))]),
    )
}

pub(super) fn participant_set(ids: &[u32]) -> HashSet<ParticipantId> {
    ids.iter().copied().map(ParticipantId::from_raw).collect()
}
