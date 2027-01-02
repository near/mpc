//! The checks of a peer's evidence after the one that opened the connection.

use super::CheckResult;
use crate::{
    indexer::tee::EvidencePolicy, metrics::networking_metrics::PEER_EVIDENCE,
    network::wire_format::EvidenceFailure, primitives::ParticipantId,
    protocol_version::NetworkProtocolVersion,
};
use mpc_attestation::{
    attestation::Attestation,
    connection_evidence::{AllowlistsAtBlock, AttestedPeer, EvidenceError},
};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Every P2P connection that is open, also those that a newer one from the same peer replaced.
#[derive(Default)]
pub(super) struct OpenConnections(Mutex<Vec<Weak<OpenConnection>>>);

impl OpenConnections {
    /// The connection counts as open until the result is dropped. Without an [`AttestedPeer`], it
    /// isn't passing and never will be.
    pub(super) fn add(
        &self,
        peer_id: ParticipantId,
        peer_version: NetworkProtocolVersion,
        attested_peer: Option<AttestedPeer>,
    ) -> Arc<OpenConnection> {
        let connection = Arc::new(OpenConnection {
            peer_id,
            peer_version,
            attested_peer: Mutex::new(attested_peer),
            closed: CancellationToken::new(),
        });
        let mut connections = self.0.lock().unwrap();
        connections.retain(|connection| connection.strong_count() > 0);
        connections.push(Arc::downgrade(&connection));
        connection
    }

    /// Checks every connection again each time the node has read the policy, which also moves the
    /// time.
    pub(super) async fn keep_rechecking(
        self: Arc<Self>,
        mut policy: watch::Receiver<EvidencePolicy>,
    ) {
        while policy.changed().await.is_ok() {
            let policy = policy.borrow_and_update().clone();
            for connection in self.all() {
                connection.recheck(&policy);
            }
        }
    }

    /// Extends every connection with the peer that sent this [`Attestation`] over this
    /// [`OpenConnection`]. Ignores what comes over one that isn't passing, since anyone who holds
    /// the peer's TLS key may have sent it.
    pub(super) fn refresh(
        &self,
        connection: &OpenConnection,
        attestation: &Attestation,
        allowlists: &AllowlistsAtBlock,
    ) {
        let Some(result) = connection.refresh(attestation, allowlists) else {
            return;
        };
        super::record(
            connection.peer_id,
            PEER_EVIDENCE,
            result.map_err(EvidenceFailure::from).into(),
        );
        for other in self.all() {
            if other.peer_id == connection.peer_id {
                other.refresh(attestation, allowlists);
            }
        }
    }

    fn all(&self) -> Vec<Arc<OpenConnection>> {
        let connections = self.0.lock().unwrap();
        connections.iter().filter_map(Weak::upgrade).collect()
    }
}

/// One P2P connection, from the exchange of evidence until it closes.
#[derive(Debug)]
pub struct OpenConnection {
    peer_id: ParticipantId,
    peer_version: NetworkProtocolVersion,
    /// [`None`] once a check has failed.
    attested_peer: Mutex<Option<AttestedPeer>>,
    /// Cancelled when the connection has to close. The dialer also cancels it once it has closed.
    pub closed: CancellationToken,
}

impl OpenConnection {
    /// Ends the pass of the connection if its evidence has expired or its code is no longer
    /// allowed. If the policy is enforced, a connection that isn't passing has to close.
    pub(super) fn recheck(&self, policy: &EvidencePolicy) {
        let mut attested_peer = self.attested_peer.lock().unwrap();
        let result = attested_peer
            .as_ref()
            .map(|peer| peer.recheck(&policy.allowlists));
        if let Some(Err(error)) = result {
            *attested_peer = None;
            let can_refresh = self.peer_version.supports(NetworkProtocolVersion::Feb2027);
            let result = match error {
                EvidenceError::InvalidQuote if !can_refresh => CheckResult::OldVersion,
                _ => CheckResult::Failed(error.into()),
            };
            super::record(self.peer_id, PEER_EVIDENCE, result);
        }
        if policy.enforced && attested_peer.is_none() {
            self.closed.cancel();
        }
    }

    /// Returns [`None`] if the connection isn't passing.
    fn refresh(
        &self,
        attestation: &Attestation,
        allowlists: &AllowlistsAtBlock,
    ) -> Option<Result<(), EvidenceError>> {
        let mut attested_peer = self.attested_peer.lock().unwrap();
        Some(attested_peer.as_mut()?.refresh(attestation, allowlists))
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{
        p2p::connection_attestor::tests::{self, BLOCK_TIME},
        protocol_version::CURRENT_PROTOCOL_VERSION,
    };
    use mpc_attestation::{
        attestation::{MOCK_EXPIRATION_DURATION_SECONDS, MockAttestation},
        connection_evidence::{BootKey, ConnectionEvidence, ConnectionRole, TeeAuthorityKind},
    };
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::time::Duration;
    use tokio::time;

    const LATER: u64 = BLOCK_TIME + 1;
    const LAST_VALID_SECOND: u64 = BLOCK_TIME + MOCK_EXPIRATION_DURATION_SECONDS;
    const NODE_IMAGE: [u8; 32] = [1; 32];

    #[test]
    fn refresh__should_extend_every_passing_connection_with_that_peer() {
        // Given
        let connections = OpenConnections::default();
        let peer_id = tests::unique_peer_id();
        let add = |peer_id, attested_peer| {
            connections.add(peer_id, CURRENT_PROTOCOL_VERSION, attested_peer)
        };
        let connection = add(peer_id, Some(attested_at(BLOCK_TIME)));
        let replaced = add(peer_id, Some(attested_at(BLOCK_TIME)));
        let not_passing = add(peer_id, None);
        let other_peer = add(tests::unique_peer_id(), Some(attested_at(BLOCK_TIME)));

        // When
        connections.refresh(&connection, &attestation(), &allowlists(LATER));

        // Then
        assert_eq!(
            [connection, replaced, not_passing, other_peer].map(attested_peer),
            [
                Some(attested_at(LATER)),
                Some(attested_at(LATER)),
                None,
                Some(attested_at(BLOCK_TIME)),
            ]
        );
        assert_eq!(
            tests::recorded(peer_id),
            tests::expected_record(&[(PEER_EVIDENCE, "passed")])
        );
    }

    #[rstest]
    #[case::fails(
        Some(attested_at(BLOCK_TIME)),
        MockAttestation::Invalid,
        &[(PEER_EVIDENCE, "code_not_allowed")]
    )]
    #[case::comes_over_a_connection_that_is_not_passing(None, MockAttestation::Valid, &[])]
    fn refresh__should_extend_no_other_connection_when_it(
        #[case] sender: Option<AttestedPeer>,
        #[case] renewed: MockAttestation,
        #[case] expected: &[(&str, &str)],
    ) {
        // Given
        let connections = OpenConnections::default();
        let peer_id = tests::unique_peer_id();
        let connection = connections.add(peer_id, CURRENT_PROTOCOL_VERSION, sender);
        let other = connections.add(
            peer_id,
            CURRENT_PROTOCOL_VERSION,
            Some(attested_at(BLOCK_TIME)),
        );

        // When
        connections.refresh(&connection, &Attestation::Mock(renewed), &allowlists(LATER));

        // Then
        assert_eq!(attested_peer(other), Some(attested_at(BLOCK_TIME)));
        assert_eq!(tests::recorded(peer_id), tests::expected_record(expected));
    }

    #[rstest]
    #[case::last_valid_second(
        CURRENT_PROTOCOL_VERSION,
        allowlists(LAST_VALID_SECOND),
        Some(attested_at(BLOCK_TIME)),
        &[]
    )]
    #[case::expired(
        CURRENT_PROTOCOL_VERSION,
        allowlists(LAST_VALID_SECOND + 1),
        None,
        &[(PEER_EVIDENCE, "invalid_quote")]
    )]
    #[case::expired_at_a_peer_too_old_to_refresh(
        NetworkProtocolVersion::Jan2027,
        allowlists(LAST_VALID_SECOND + 1),
        None,
        &[(PEER_EVIDENCE, "old_version")]
    )]
    #[case::image_removed(
        NetworkProtocolVersion::Jan2027,
        tests::allowlists_at(LATER),
        None,
        &[(PEER_EVIDENCE, "code_not_allowed")]
    )]
    #[tokio::test(start_paused = true)]
    async fn keep_rechecking__should_count_a_failure_once(
        #[case] peer_version: NetworkProtocolVersion,
        #[case] changed: AllowlistsAtBlock,
        #[case] expected_peer: Option<AttestedPeer>,
        #[case] expected: &[(&str, &str)],
    ) {
        // Given
        let connections = Arc::<OpenConnections>::default();
        let peer_id = tests::unique_peer_id();
        let connection = connections.add(peer_id, peer_version, Some(attested_at(BLOCK_TIME)));
        drop(connections.add(peer_id, peer_version, Some(attested_at(BLOCK_TIME))));
        let policy = |allowlists| EvidencePolicy {
            allowlists,
            enforced: false,
        };
        let (sender, receiver) = watch::channel(policy(allowlists(BLOCK_TIME)));
        tokio::spawn(connections.clone().keep_rechecking(receiver));

        // When
        for _ in 0..2 {
            sender.send_replace(policy(changed.clone()));
            time::sleep(Duration::from_millis(1)).await;
        }

        // Then
        assert_eq!(attested_peer(connection), expected_peer);
        assert_eq!(tests::recorded(peer_id), tests::expected_record(expected));
    }

    fn allowlists(block_time: u64) -> AllowlistsAtBlock {
        AllowlistsAtBlock {
            node_image_hashes: vec![NODE_IMAGE.into()],
            ..tests::allowlists_at(block_time)
        }
    }

    fn attestation() -> Attestation {
        Attestation::Mock(MockAttestation::WithConstraints {
            mpc_docker_image_hash: Some(NODE_IMAGE.into()),
            launcher_docker_compose_hash: None,
            expiry_timestamp_seconds: None,
            expected_measurements: None,
        })
    }

    /// The same node process each time, whose evidence was checked at the given time.
    fn attested_at(block_time: u64) -> AttestedPeer {
        let exporter_value = [0; 32].into();
        let boot_key = BootKey::generate(&mut StdRng::seed_from_u64(1));
        ConnectionEvidence::new(
            attestation(),
            &boot_key,
            ConnectionRole::Dialer,
            &exporter_value,
        )
        .verify(
            [2; 32].into(),
            ConnectionRole::Dialer,
            &exporter_value,
            TeeAuthorityKind::Local,
            &allowlists(block_time),
        )
        .unwrap()
    }

    impl OpenConnection {
        /// To a peer that showed no evidence.
        pub fn not_passing(peer_version: NetworkProtocolVersion) -> Arc<Self> {
            OpenConnections::default().add(tests::unique_peer_id(), peer_version, None)
        }
    }

    fn attested_peer(connection: Arc<OpenConnection>) -> Option<AttestedPeer> {
        connection.attested_peer.lock().unwrap().take()
    }
}
