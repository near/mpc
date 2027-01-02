//! The exchange of [`ConnectionEvidence`] that opens a P2P connection, and the checks that follow
//! while it stays open.

mod open_connections;
mod own_attestation;

pub(super) use open_connections::OpenConnection;

use crate::{
    home_paths,
    indexer::tee::EvidencePolicy,
    metrics::networking_metrics::{EVIDENCE_CHECKS, OWN_EVIDENCE, PEER_EVIDENCE},
    network::wire_format::EvidenceFailure,
    primitives::ParticipantId,
    protocol_version::NetworkProtocolVersion,
    tee::remote_attestation::GenerateAttestation,
};
use borsh::{BorshDeserialize, BorshSerialize};
use derive_more::Display;
use ed25519_dalek::VerifyingKey;
use mpc_attestation::{
    attestation::Attestation,
    connection_evidence::{
        AttestedPeer, BootKey, ConnectionEvidence, ConnectionRole, EXPORTER_LABEL, ExporterValue,
        TeeAuthorityKind,
    },
    report_data::{Ed25519PublicKey, ReportDataV2},
};
use mpc_tls::tls;
use open_connections::OpenConnections;
use own_attestation::OwnAttestation;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rustls::ConnectionCommon;
use std::{io, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};
use tokio_util::time::FutureExt;

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Evidence from a CVM takes up about 30 KB.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Shows peers what code this process runs, and checks what code they run, from the moment a
/// connection opens until it closes.
pub struct ConnectionAttestor {
    boot_key: BootKey,
    tee_authority: TeeAuthorityKind,
    /// Binds the boot key. [`None`] until the node gets one.
    attestation: watch::Receiver<Option<Attestation>>,
    policy: watch::Receiver<EvidencePolicy>,
    open_connections: Arc<OpenConnections>,
}

impl ConnectionAttestor {
    /// Generates the boot key of this process and gets an attestation that binds it. When that
    /// fails, the node goes on without evidence and tries again in the background.
    pub(crate) async fn start(
        tee_authority: TeeAuthorityKind,
        generator: impl GenerateAttestation + 'static,
        tls_public_key: &VerifyingKey,
        policy: watch::Receiver<EvidencePolicy>,
        home_dir: &Path,
    ) -> Self {
        let boot_key = BootKey::generate(&mut UnwrapErr(SysRng));
        let report_data = ReportDataV2::new(tls_public_key.to_bytes(), boot_key.public_key());
        let attestation = OwnAttestation::keep(
            generator,
            report_data.into(),
            policy.clone(),
            home_paths::evidence_collateral_file(home_dir),
        )
        .await;
        Self::new(boot_key, tee_authority, attestation, policy)
    }

    fn new(
        boot_key: BootKey,
        tee_authority: TeeAuthorityKind,
        attestation: watch::Receiver<Option<Attestation>>,
        policy: watch::Receiver<EvidencePolicy>,
    ) -> Self {
        let open_connections = Arc::<OpenConnections>::default();
        tokio::spawn(open_connections.clone().keep_rechecking(policy.clone()));
        Self {
            boot_key,
            tee_authority,
            attestation,
            policy,
            open_connections,
        }
    }

    /// Changes each time this node's attestation is renewed from now on.
    pub(super) fn renewals(&self) -> watch::Receiver<Option<Attestation>> {
        let mut renewals = self.attestation.clone();
        renewals.mark_unchanged();
        renewals
    }

    /// Takes over the renewed [`Attestation`] that the peer sent over this [`OpenConnection`].
    pub(super) fn refresh(&self, connection: &OpenConnection, attestation: &Attestation) {
        let allowlists = self.policy.borrow().allowlists.clone();
        self.open_connections
            .refresh(connection, attestation, &allowlists);
    }

    /// Exchanges evidence with the peer over a new connection, and records how the check went at
    /// both ends. Evidence that fails its check is only reported, unless participants voted to
    /// enforce it: then the call fails. It also fails if the peer doesn't complete the exchange,
    /// since the stream can't carry anything else after that. Keep the result for as long as the
    /// connection is open.
    pub(super) async fn exchange_evidence(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        session: &TlsSession,
        peer_id: ParticipantId,
        peer_version: NetworkProtocolVersion,
    ) -> Result<Arc<OpenConnection>, ExchangeError> {
        if !peer_version.supports(NetworkProtocolVersion::Jan2027) {
            record(peer_id, PEER_EVIDENCE, CheckResult::OldVersion);
            return self.open(peer_id, peer_version, None);
        }
        let result = self
            .exchange(stream, session, peer_id)
            .timeout(EXCHANGE_TIMEOUT)
            .await
            .unwrap_or(Err(ExchangeError::TimedOut));
        match result {
            Err(ExchangeError::TimedOut) => record(peer_id, PEER_EVIDENCE, CheckResult::TimedOut),
            Err(ExchangeError::Oversized) => record(peer_id, PEER_EVIDENCE, CheckResult::Oversized),
            Ok(_) | Err(ExchangeError::NotPassing | ExchangeError::Io(_)) => {}
        }
        self.open(peer_id, peer_version, result?)
    }

    async fn exchange(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        session: &TlsSession,
        peer_id: ParticipantId,
    ) -> Result<Option<AttestedPeer>, ExchangeError> {
        let own_evidence = self.attestation.borrow().clone().map(|attestation| {
            ConnectionEvidence::new(
                attestation,
                &self.boot_key,
                session.own_role,
                &session.exporter_value,
            )
        });
        let (mut reader, mut writer) = tokio::io::split(stream);

        let ((), peer_evidence) =
            tokio::try_join!(send(&mut writer, &own_evidence), receive(&mut reader))?;
        let checked = self.check(peer_evidence, session);
        let peer_verdict = checked.as_ref().map(|_| ()).map_err(|failure| *failure);
        record(peer_id, PEER_EVIDENCE, peer_verdict.into());

        let ((), own_verdict) =
            tokio::try_join!(send(&mut writer, &peer_verdict), receive(&mut reader))?;
        // Anyone can claim that this node's evidence failed, so only a peer that runs approved
        // code is believed
        if peer_verdict.is_ok() {
            let own_result = own_verdict.map_or(CheckResult::Unknown, EvidenceVerdict::into);
            record(peer_id, OWN_EVIDENCE, own_result);
            // The peer closes the connection, so this end must not take it for open
            if self.policy.borrow().enforced && !matches!(own_result, CheckResult::Passed) {
                return Err(ExchangeError::NotPassing);
            }
        }
        Ok(checked.ok())
    }

    fn open(
        &self,
        peer_id: ParticipantId,
        peer_version: NetworkProtocolVersion,
        attested_peer: Option<AttestedPeer>,
    ) -> Result<Arc<OpenConnection>, ExchangeError> {
        let connection = self
            .open_connections
            .add(peer_id, peer_version, attested_peer);
        // The policy may have changed since the check
        connection.recheck(&self.policy.borrow());
        if connection.closed.is_cancelled() {
            return Err(ExchangeError::NotPassing);
        }
        Ok(connection)
    }

    fn check(
        &self,
        evidence: Option<Option<ConnectionEvidence>>,
        session: &TlsSession,
    ) -> Result<AttestedPeer, EvidenceFailure> {
        let peer_role = match session.own_role {
            ConnectionRole::Dialer => ConnectionRole::Listener,
            ConnectionRole::Listener => ConnectionRole::Dialer,
        };
        // A borrow would block the next update of the policy for as long as the check takes
        let allowlists = self.policy.borrow().allowlists.clone();
        let attested_peer = evidence
            .ok_or(EvidenceFailure::Malformed)?
            .ok_or(EvidenceFailure::Missing)?
            .verify(
                session.peer_tls_key,
                peer_role,
                &session.exporter_value,
                self.tee_authority,
                &allowlists,
            )?;
        Ok(attested_peer)
    }
}

/// What evidence has to match: this end's role in a TLS connection, the value that only its two
/// ends derive, and the key that the peer presented in the handshake.
pub(super) struct TlsSession {
    own_role: ConnectionRole,
    exporter_value: ExporterValue,
    peer_tls_key: Ed25519PublicKey,
}

impl TlsSession {
    pub(super) fn new<Data>(
        connection: &ConnectionCommon<Data>,
        own_role: ConnectionRole,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            own_role,
            exporter_value: connection
                .export_keying_material([0; 32], EXPORTER_LABEL, None)?
                .into(),
            peer_tls_key: tls::extract_public_key(connection)?.to_bytes().into(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ExchangeError {
    #[error("the evidence of one end did not pass")]
    NotPassing,
    #[error("the peer did not complete the exchange of evidence in time")]
    TimedOut,
    #[error("the peer announced more evidence than this node accepts")]
    Oversized,
    #[error("the connection broke during the exchange of evidence")]
    Io(#[from] io::Error),
}

type EvidenceVerdict = Result<(), EvidenceFailure>;

/// The `result` label of [`EVIDENCE_CHECKS`].
#[derive(Clone, Copy, Display)]
#[display(rename_all = "snake_case")]
enum CheckResult {
    Passed,
    #[display("{_0}")]
    Failed(EvidenceFailure),
    /// The peer is too old to exchange evidence.
    OldVersion,
    Oversized,
    TimedOut,
    /// The peer's verdict is none that this version knows.
    Unknown,
}

impl From<EvidenceVerdict> for CheckResult {
    fn from(verdict: EvidenceVerdict) -> Self {
        match verdict {
            Ok(()) => Self::Passed,
            Err(failure) => Self::Failed(failure),
        }
    }
}

fn record(peer_id: ParticipantId, evidence: &str, result: CheckResult) {
    EVIDENCE_CHECKS
        .with_label_values(&[&peer_id.to_string(), evidence, &result.to_string()])
        .inc();
    match result {
        CheckResult::Passed => {}
        CheckResult::OldVersion | CheckResult::Failed(EvidenceFailure::MockUnderDstack) => {
            tracing::info!(%peer_id, evidence, %result, "evidence did not pass on a P2P connection")
        }
        _ => {
            tracing::warn!(%peer_id, evidence, %result, "evidence did not pass on a P2P connection")
        }
    }
}

async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl BorshSerialize,
) -> Result<(), ExchangeError> {
    let message = borsh::to_vec(message)?;
    let length = u32::try_from(message.len()).map_err(io::Error::other)?;
    writer.write_u32(length).await?;
    writer.write_all(&message).await?;
    writer.flush().await?;
    Ok(())
}

/// Returns [`None`] for a message that doesn't decode. Reads nothing past the message, since what
/// follows it may not belong to the exchange.
async fn receive<T: BorshDeserialize>(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<Option<T>, ExchangeError> {
    let length = usize::try_from(reader.read_u32().await?).map_err(io::Error::other)?;
    if length > MAX_MESSAGE_BYTES {
        return Err(ExchangeError::Oversized);
    }
    let mut message = vec![0; length];
    reader.read_exact(&mut message).await?;
    Ok(borsh::from_slice(&message).ok())
}

#[cfg(test)]
#[expect(non_snake_case)]
pub(super) mod tests {
    use super::*;
    use crate::protocol_version::CURRENT_PROTOCOL_VERSION;
    use ed25519_dalek::SigningKey;
    use mpc_attestation::{
        attestation::{MockAttestation, UnixSeconds},
        collateral::Collateral,
        connection_evidence::AllowlistsAtBlock,
        report_data::ReportData,
    };
    use prometheus::core::Collector;
    use rstest::rstest;
    use serial_test::serial;
    use std::{
        assert_matches,
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicU32, Ordering},
        },
    };
    use tee_authority::tee_authority::AttestationError;
    use tokio::io::DuplexStream;
    use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

    const DIALER_KEY: [u8; 32] = [1; 32];
    const LISTENER_KEY: [u8; 32] = [2; 32];
    pub const BLOCK_TIME: u64 = 1_800_000_000;
    /// Smaller than any evidence, so that an end can't send its own without reading the peer's.
    const STREAM_BUFFER_BYTES: usize = 64;

    struct End<Stream> {
        stream: Stream,
        session: TlsSession,
    }

    type DialerEnd = End<client::TlsStream<DuplexStream>>;
    type ListenerEnd = End<server::TlsStream<DuplexStream>>;

    #[tokio::test]
    #[serial(own_evidence_renewals)]
    async fn start__should_attest_to_the_tls_key_and_the_boot_key() {
        // Given
        let home_dir = tempfile::tempdir().unwrap();
        let tls_public_key = SigningKey::from(DIALER_KEY).verifying_key();
        let generator = RecordingGenerator::default();
        let (_, policy) = watch::channel(policy_at(BLOCK_TIME, false));

        // When
        let attestor = ConnectionAttestor::start(
            TeeAuthorityKind::Local,
            generator.clone(),
            &tls_public_key,
            policy,
            home_dir.path(),
        )
        .await;

        // Then
        let expected = ReportDataV2::new(tls_public_key.to_bytes(), attestor.boot_key.public_key());
        assert_eq!(*generator.0.lock().unwrap(), [expected.to_bytes()]);
    }

    #[rstest]
    #[case::valid(
        TeeAuthorityKind::Local,
        Some(MockAttestation::Valid),
        "passed",
        &[(PEER_EVIDENCE, "passed"), (OWN_EVIDENCE, "passed")]
    )]
    #[case::invalid(
        TeeAuthorityKind::Local,
        Some(MockAttestation::Invalid),
        "code_not_allowed",
        &[(PEER_EVIDENCE, "code_not_allowed")]
    )]
    #[case::missing(
        TeeAuthorityKind::Local,
        None,
        "missing",
        &[(PEER_EVIDENCE, "missing")]
    )]
    #[case::mock_under_dstack(
        TeeAuthorityKind::Dstack,
        Some(MockAttestation::Valid),
        "mock_under_dstack",
        &[(PEER_EVIDENCE, "mock_under_dstack")]
    )]
    #[tokio::test]
    async fn exchange_evidence__should_record_the_check_at_both_ends(
        #[values(false, true)] enforced: bool,
        #[case] dialer_authority: TeeAuthorityKind,
        #[case] listener_attestation: Option<MockAttestation>,
        #[case] result: &str,
        #[case] recorded_by_dialer: &[(&str, &str)],
    ) {
        // Given
        let (mut dialer, mut listener) = connect().await;
        let (dialer_id, listener_id) = (unique_peer_id(), unique_peer_id());
        let (dialer_attestor, dialer_inputs) =
            ConnectionAttestor::with_mock(dialer_authority, Some(MockAttestation::Valid));
        let (listener_attestor, listener_inputs) =
            ConnectionAttestor::with_mock(TeeAuthorityKind::Local, listener_attestation);
        for inputs in [&dialer_inputs, &listener_inputs] {
            inputs.policy.send_replace(policy_at(BLOCK_TIME, enforced));
        }

        // When
        let (dialer_result, listener_result) = tokio::join!(
            dialer_attestor.exchange_evidence(
                &mut dialer.stream,
                &dialer.session,
                listener_id,
                CURRENT_PROTOCOL_VERSION,
            ),
            listener_attestor.exchange_evidence(
                &mut listener.stream,
                &listener.session,
                dialer_id,
                CURRENT_PROTOCOL_VERSION,
            ),
        );

        // Then
        let connected = result == "passed" || !enforced;
        assert_eq!(
            [dialer_result, listener_result].map(is_open),
            [connected; 2]
        );
        assert_eq!(recorded(listener_id), expected_record(recorded_by_dialer));
        assert_eq!(
            recorded(dialer_id),
            expected_record(&[(PEER_EVIDENCE, "passed"), (OWN_EVIDENCE, result)])
        );
    }

    /// The peer always claims that this node's evidence failed, which counts only if its own
    /// passes.
    #[rstest]
    #[case::evidence_from_another_connection(
        |_: &TlsSession, other: &TlsSession| [
            message(&Some(valid_evidence(other))),
            message(&EvidenceVerdict::Err(EvidenceFailure::InvalidQuote)),
        ],
        Err(EvidenceFailure::InvalidSignature),
        &[(PEER_EVIDENCE, "invalid_signature")]
    )]
    #[case::undecodable_evidence(
        |_: &TlsSession, _: &TlsSession| [
            message(&[42; 100]),
            message(&EvidenceVerdict::Err(EvidenceFailure::InvalidQuote)),
        ],
        Err(EvidenceFailure::Malformed),
        &[(PEER_EVIDENCE, "malformed")]
    )]
    #[case::verdict_of_a_newer_version(
        |this: &TlsSession, _: &TlsSession| [
            message(&Some(valid_evidence(this))),
            message(&[0, u8::MAX]),
        ],
        Ok(()),
        &[(PEER_EVIDENCE, "passed"), (OWN_EVIDENCE, "unknown")]
    )]
    #[tokio::test]
    async fn exchange_evidence__should_judge_whatever_the_peer_sends(
        #[case] sent_by_peer: fn(&TlsSession, &TlsSession) -> [Vec<u8>; 2],
        #[case] told_to_peer: EvidenceVerdict,
        #[case] expected: &[(&str, &str)],
    ) {
        // Given
        let (mut peer, mut listener) = connect().await;
        let (other_connection, _) = connect().await;
        let sent_by_peer = sent_by_peer(&peer.session, &other_connection.session).concat();
        let peer_id = unique_peer_id();
        let attestor = ConnectionAttestor::local();

        // When
        let (result, received_by_peer) = tokio::join!(
            attestor.exchange_evidence(
                &mut listener.stream,
                &listener.session,
                peer_id,
                CURRENT_PROTOCOL_VERSION,
            ),
            run_scripted_peer(&mut peer.stream, &sent_by_peer),
        );

        // Then
        assert_matches!(result, Ok(_));
        assert_eq!(received_by_peer, Some(told_to_peer));
        assert_eq!(recorded(peer_id), expected_record(expected));
    }

    #[rstest]
    #[case::stalled(&[], "timed_out")]
    #[case::stalled_within_a_message(&[0, 0, 0, 2, 0], "timed_out")]
    #[case::oversized(&(1024 * 1024 + 1_u32).to_be_bytes(), "oversized")]
    #[tokio::test(start_paused = true)]
    async fn exchange_evidence__should_fail_when_the_peer_does_not_complete_it(
        #[case] sent_by_peer: &[u8],
        #[case] expected: &str,
    ) {
        // Given
        let (mut peer, mut listener) = connect().await;
        let peer_id = unique_peer_id();
        peer.stream.write_all(sent_by_peer).await.unwrap();
        peer.stream.flush().await.unwrap();

        // When
        let result = ConnectionAttestor::local()
            .exchange_evidence(
                &mut listener.stream,
                &listener.session,
                peer_id,
                CURRENT_PROTOCOL_VERSION,
            )
            .timeout(2 * EXCHANGE_TIMEOUT)
            .await;

        // Then
        assert_matches!(result, Ok(Err(_)));
        assert_eq!(
            recorded(peer_id),
            expected_record(&[(PEER_EVIDENCE, expected)])
        );
    }

    #[rstest]
    #[tokio::test]
    async fn exchange_evidence__should_send_nothing_to_an_older_peer(
        #[values(false, true)] enforced: bool,
    ) {
        // Given
        let (mut dialer, mut listener) = connect().await;
        let peer_id = unique_peer_id();
        let (attestor, inputs) =
            ConnectionAttestor::with_mock(TeeAuthorityKind::Local, Some(MockAttestation::Valid));
        inputs.policy.send_replace(policy_at(BLOCK_TIME, enforced));

        // When
        let result = attestor
            .exchange_evidence(
                &mut dialer.stream,
                &dialer.session,
                peer_id,
                NetworkProtocolVersion::Oct2026,
            )
            .await;

        // Then
        dialer.stream.shutdown().await.unwrap();
        let mut sent = vec![];
        listener.stream.read_to_end(&mut sent).await.unwrap();
        assert_eq!(is_open(result), !enforced);
        assert_eq!(sent, Vec::<u8>::new());
        assert_eq!(
            recorded(peer_id),
            expected_record(&[(PEER_EVIDENCE, "old_version")])
        );
    }

    fn is_open(result: Result<Arc<OpenConnection>, ExchangeError>) -> bool {
        match result {
            Ok(_) => true,
            Err(ExchangeError::NotPassing) => false,
            Err(error) => panic!("the peer should complete the exchange: {error}"),
        }
    }

    /// What a test can change about a [`ConnectionAttestor`].
    pub struct Inputs {
        pub attestation: watch::Sender<Option<Attestation>>,
        pub policy: watch::Sender<EvidencePolicy>,
    }

    impl ConnectionAttestor {
        /// Shows mock evidence that passes, and accepts such evidence.
        pub fn local() -> Self {
            Self::with_mock(TeeAuthorityKind::Local, Some(MockAttestation::Valid)).0
        }

        pub fn with_mock(
            tee_authority: TeeAuthorityKind,
            attestation: Option<MockAttestation>,
        ) -> (Self, Inputs) {
            let boot_key = BootKey::generate(&mut UnwrapErr(SysRng));
            let (attestation_sender, attestation) =
                watch::channel(attestation.map(Attestation::Mock));
            let (policy_sender, policy) = watch::channel(policy_at(BLOCK_TIME, false));
            (
                Self::new(boot_key, tee_authority, attestation, policy),
                Inputs {
                    attestation: attestation_sender,
                    policy: policy_sender,
                },
            )
        }
    }

    pub fn policy_at(block_time: u64, enforced: bool) -> EvidencePolicy {
        EvidencePolicy {
            allowlists: allowlists_at(block_time),
            enforced,
        }
    }

    pub fn allowlists_at(block_time: u64) -> AllowlistsAtBlock {
        AllowlistsAtBlock {
            block_time: UnixSeconds(block_time),
            node_image_hashes: vec![],
            launcher_compose_hashes: vec![],
            os_measurements: vec![],
        }
    }

    /// Keeps the report data that each attestation should bind.
    #[derive(Clone, Default)]
    struct RecordingGenerator(Arc<Mutex<Vec<[u8; 64]>>>);

    impl GenerateAttestation for RecordingGenerator {
        async fn generate_attestation(
            &self,
            report_data: ReportData,
            _collateral: Option<Collateral>,
        ) -> Result<Attestation, AttestationError> {
            self.0.lock().unwrap().push(report_data.to_bytes());
            Ok(Attestation::Mock(MockAttestation::Valid))
        }
    }

    async fn connect() -> (DialerEnd, ListenerEnd) {
        let (_, client_config) = tls::configure_tls(&SigningKey::from(DIALER_KEY)).unwrap();
        let (server_config, _) = tls::configure_tls(&SigningKey::from(LISTENER_KEY)).unwrap();
        let (dialer, listener) = tokio::io::duplex(STREAM_BUFFER_BYTES);
        let (dialer, listener) = tokio::try_join!(
            TlsConnector::from(Arc::new(client_config))
                .connect("dummy".try_into().unwrap(), dialer),
            TlsAcceptor::from(Arc::new(server_config)).accept(listener),
        )
        .unwrap();
        let dialer_session = TlsSession::new(dialer.get_ref().1, ConnectionRole::Dialer).unwrap();
        let listener_session =
            TlsSession::new(listener.get_ref().1, ConnectionRole::Listener).unwrap();
        (
            End {
                stream: dialer,
                session: dialer_session,
            },
            End {
                stream: listener,
                session: listener_session,
            },
        )
    }

    fn valid_evidence(session: &TlsSession) -> ConnectionEvidence {
        ConnectionEvidence::new(
            Attestation::Mock(MockAttestation::Valid),
            &ConnectionAttestor::local().boot_key,
            session.own_role,
            &session.exporter_value,
        )
    }

    fn message(content: &impl BorshSerialize) -> Vec<u8> {
        let content = borsh::to_vec(content).unwrap();
        let length = u32::try_from(content.len()).unwrap();
        [length.to_be_bytes().to_vec(), content].concat()
    }

    /// Sends these bytes, and returns the verdict of the node at the other end.
    async fn run_scripted_peer(
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        bytes: &[u8],
    ) -> Option<EvidenceVerdict> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write = async {
            writer.write_all(bytes).await?;
            Ok(writer.flush().await?)
        };
        let read = async {
            receive::<Option<ConnectionEvidence>>(&mut reader).await?;
            receive(&mut reader).await
        };
        let ((), verdict) = tokio::try_join!(write, read).unwrap();
        verdict
    }

    /// Metrics are global to the process, so every test counts under a peer of its own.
    pub fn unique_peer_id() -> ParticipantId {
        static NEXT: AtomicU32 = AtomicU32::new(1_000_000);
        ParticipantId::from_raw(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The counts of [`EVIDENCE_CHECKS`] for a peer, by evidence and result.
    pub fn recorded(peer_id: ParticipantId) -> BTreeMap<(String, String), f64> {
        EVIDENCE_CHECKS
            .collect()
            .iter()
            .flat_map(|family| family.get_metric())
            .filter_map(|metric| {
                let labels: BTreeMap<_, _> = metric
                    .get_label()
                    .iter()
                    .map(|label| (label.name(), label.value().to_owned()))
                    .collect();
                (labels["peer_participant_id"] == peer_id.to_string()).then(|| {
                    let key = (labels["evidence"].clone(), labels["result"].clone());
                    (key, metric.get_counter().get_value())
                })
            })
            .collect()
    }

    pub fn expected_record(results: &[(&str, &str)]) -> BTreeMap<(String, String), f64> {
        let mut counts = BTreeMap::new();
        for (evidence, result) in results {
            *counts
                .entry((evidence.to_string(), result.to_string()))
                .or_default() += 1.0;
        }
        counts
    }
}
