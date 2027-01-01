//! The exchange of [`ConnectionEvidence`] that opens a P2P connection.

use crate::{
    metrics::networking_metrics::{EVIDENCE_CHECKS, OWN_EVIDENCE, PEER_EVIDENCE},
    network::wire_format::EvidenceFailure,
    primitives::ParticipantId,
    protocol_version::NetworkProtocolVersion,
    tee::remote_attestation::{self, GenerateAttestation},
};
use borsh::{BorshDeserialize, BorshSerialize};
use derive_more::Display;
use ed25519_dalek::VerifyingKey;
use mpc_attestation::{
    attestation::Attestation,
    connection_evidence::{
        AllowlistsAtBlock, BootKey, ConnectionEvidence, ConnectionRole, EXPORTER_LABEL,
        ExporterValue, TeeAuthorityKind,
    },
    report_data::{Ed25519PublicKey, ReportData, ReportDataV2},
};
use mpc_tls::tls;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rustls::ConnectionCommon;
use std::{io, time::Duration};
use tee_authority::tee_authority::TeeAuthority;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time,
};
use tokio_util::time::FutureExt;

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Evidence from a CVM takes up about 30 KB.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

const ATTESTATION_RENEWAL_INTERVAL: Duration = Duration::from_hours(1);
const ATTESTATION_RETRY_INTERVAL: Duration = Duration::from_mins(1);

/// Shows peers what code this process runs, and checks what code they run, when a connection
/// opens.
pub struct ConnectionAttestor {
    boot_key: BootKey,
    tee_authority: TeeAuthorityKind,
    /// Binds the boot key. [`None`] until the node gets one.
    attestation: watch::Receiver<Option<Attestation>>,
    allowlists: watch::Receiver<AllowlistsAtBlock>,
}

impl ConnectionAttestor {
    /// Generates the boot key of this process and gets an attestation that binds it. When that
    /// fails, the node goes on without evidence and tries again in the background.
    pub async fn start(
        tee_authority: TeeAuthority,
        tls_public_key: &VerifyingKey,
        allowlists: watch::Receiver<AllowlistsAtBlock>,
    ) -> Self {
        let boot_key = BootKey::generate(&mut UnwrapErr(SysRng));
        let report_data = ReportDataV2::new(tls_public_key.to_bytes(), boot_key.public_key());
        Self {
            boot_key,
            tee_authority: tee_authority.kind(),
            attestation: keep_attested(tee_authority, report_data.into()).await,
            allowlists,
        }
    }

    /// Exchanges evidence with the peer over a new connection, and records how the check went at
    /// both ends. Evidence that fails its check is only reported. The call fails if the peer
    /// doesn't complete the exchange, since the stream can't carry anything else after that.
    pub(super) async fn exchange_evidence(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        session: &TlsSession,
        peer_id: ParticipantId,
        peer_version: NetworkProtocolVersion,
    ) -> Result<(), ExchangeError> {
        if !peer_version.supports(NetworkProtocolVersion::Jan2027) {
            record(peer_id, PEER_EVIDENCE, CheckResult::OldVersion);
            return Ok(());
        }
        let result = self
            .exchange(stream, session, peer_id)
            .timeout(EXCHANGE_TIMEOUT)
            .await
            .unwrap_or(Err(ExchangeError::TimedOut));
        match result {
            Err(ExchangeError::TimedOut) => record(peer_id, PEER_EVIDENCE, CheckResult::TimedOut),
            Err(ExchangeError::Oversized) => record(peer_id, PEER_EVIDENCE, CheckResult::Oversized),
            Ok(()) | Err(ExchangeError::Io(_)) => {}
        }
        result
    }

    async fn exchange(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        session: &TlsSession,
        peer_id: ParticipantId,
    ) -> Result<(), ExchangeError> {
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
        let peer_verdict = self.check(peer_evidence, session);
        record(peer_id, PEER_EVIDENCE, peer_verdict.into());

        let ((), own_verdict) =
            tokio::try_join!(send(&mut writer, &peer_verdict), receive(&mut reader))?;
        // Anyone can claim that this node's evidence failed, so only a peer that runs approved
        // code is believed
        if peer_verdict.is_ok() {
            let own_result = own_verdict.map_or(CheckResult::Unknown, EvidenceVerdict::into);
            record(peer_id, OWN_EVIDENCE, own_result);
        }
        Ok(())
    }

    fn check(
        &self,
        evidence: Option<Option<ConnectionEvidence>>,
        session: &TlsSession,
    ) -> EvidenceVerdict {
        let peer_role = match session.own_role {
            ConnectionRole::Dialer => ConnectionRole::Listener,
            ConnectionRole::Listener => ConnectionRole::Dialer,
        };
        // A borrow would block the next update of the allowlists for as long as the check takes
        let allowlists = self.allowlists.borrow().clone();
        evidence
            .ok_or(EvidenceFailure::Malformed)?
            .ok_or(EvidenceFailure::Missing)?
            .verify(
                session.peer_tls_key,
                peer_role,
                &session.exporter_value,
                self.tee_authority,
                &allowlists,
            )?;
        Ok(())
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

/// Returns after the first attempt, and keeps renewing the attestation in the background, so that
/// its collateral doesn't expire. An attempt that fails leaves the last attestation in place.
async fn keep_attested(
    generator: impl GenerateAttestation + 'static,
    report_data: ReportData,
) -> watch::Receiver<Option<Attestation>> {
    let (sender, receiver) = watch::channel(
        remote_attestation::generate_attestation(&generator, report_data.clone()).await,
    );
    tokio::spawn(async move {
        loop {
            let delay = if sender.borrow().is_some() {
                ATTESTATION_RENEWAL_INTERVAL
            } else {
                ATTESTATION_RETRY_INTERVAL
            };
            time::sleep(delay).await;
            let renewed =
                remote_attestation::generate_attestation(&generator, report_data.clone()).await;
            if renewed.is_some() {
                sender.send_replace(renewed);
            }
        }
    });
    receiver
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
mod tests {
    use super::*;
    use crate::protocol_version::CURRENT_PROTOCOL_VERSION;
    use ed25519_dalek::SigningKey;
    use mpc_attestation::attestation::{MockAttestation, UnixSeconds};
    use prometheus::core::Collector;
    use rstest::rstest;
    use std::{
        assert_matches,
        collections::{BTreeMap, VecDeque},
        sync::{
            Arc, Mutex,
            atomic::{AtomicU32, Ordering},
        },
    };
    use tee_authority::tee_authority::AttestationError;
    use tokio::io::DuplexStream;
    use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

    const DIALER_KEY: [u8; 32] = [1; 32];
    const LISTENER_KEY: [u8; 32] = [2; 32];
    const REPORT_DATA_KEY: [u8; 32] = [3; 32];
    /// Smaller than any evidence, so that an end can't send its own without reading the peer's.
    const STREAM_BUFFER_BYTES: usize = 64;

    struct End<Stream> {
        stream: Stream,
        session: TlsSession,
    }

    type DialerEnd = End<client::TlsStream<DuplexStream>>;
    type ListenerEnd = End<server::TlsStream<DuplexStream>>;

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
        #[case] dialer_authority: TeeAuthorityKind,
        #[case] listener_attestation: Option<MockAttestation>,
        #[case] result: &str,
        #[case] recorded_by_dialer: &[(&str, &str)],
    ) {
        // Given
        let (mut dialer, mut listener) = connect().await;
        let (dialer_id, listener_id) = (unique_peer_id(), unique_peer_id());
        let dialer_attestor =
            ConnectionAttestor::with_mock(dialer_authority, Some(MockAttestation::Valid));
        let listener_attestor =
            ConnectionAttestor::with_mock(TeeAuthorityKind::Local, listener_attestation);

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
        assert_matches!((dialer_result, listener_result), (Ok(()), Ok(())));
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
        assert_matches!(result, Ok(()));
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

    #[tokio::test]
    async fn exchange_evidence__should_send_nothing_to_an_older_peer() {
        // Given
        let (mut dialer, mut listener) = connect().await;
        let peer_id = unique_peer_id();

        // When
        let result = ConnectionAttestor::local()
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
        assert_matches!(result, Ok(()));
        assert_eq!(sent, Vec::<u8>::new());
        assert_eq!(
            recorded(peer_id),
            expected_record(&[(PEER_EVIDENCE, "old_version")])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn keep_attested__should_retry_and_keep_the_last_attestation() {
        // Given
        let generator = ScriptedGenerator(Mutex::new(VecDeque::from([
            None,
            Some(MockAttestation::Valid),
            None,
            Some(MockAttestation::Invalid),
        ])));
        let report_data = ReportDataV2::new(REPORT_DATA_KEY, REPORT_DATA_KEY);

        // When
        let attestation = keep_attested(generator, report_data.into()).await;
        let mut held = vec![held_mock(&attestation)];
        for interval in [
            ATTESTATION_RETRY_INTERVAL,
            ATTESTATION_RENEWAL_INTERVAL,
            ATTESTATION_RENEWAL_INTERVAL,
        ] {
            time::sleep(interval + Duration::from_millis(1)).await;
            held.push(held_mock(&attestation));
        }

        // Then
        assert_eq!(
            held,
            [
                None,
                Some(MockAttestation::Valid),
                Some(MockAttestation::Valid),
                Some(MockAttestation::Invalid),
            ]
        );
    }

    impl ConnectionAttestor {
        /// Shows mock evidence that passes, and accepts such evidence.
        pub fn local() -> Self {
            Self::with_mock(TeeAuthorityKind::Local, Some(MockAttestation::Valid))
        }

        fn with_mock(
            tee_authority: TeeAuthorityKind,
            attestation: Option<MockAttestation>,
        ) -> Self {
            let (_, attestation) = watch::channel(attestation.map(Attestation::Mock));
            let (_, allowlists) = watch::channel(AllowlistsAtBlock {
                block_time: UnixSeconds(1_800_000_000),
                node_image_hashes: vec![],
                launcher_compose_hashes: vec![],
                os_measurements: vec![],
            });
            Self {
                boot_key: BootKey::generate(&mut UnwrapErr(SysRng)),
                tee_authority,
                attestation,
                allowlists,
            }
        }
    }

    struct ScriptedGenerator(Mutex<VecDeque<Option<MockAttestation>>>);

    impl GenerateAttestation for ScriptedGenerator {
        async fn generate_attestation(
            &self,
            _report_data: ReportData,
        ) -> Result<Attestation, AttestationError> {
            let next = self.0.lock().unwrap().pop_front().flatten();
            next.map(Attestation::Mock)
                .ok_or(AttestationError::InvalidEndpoint)
        }
    }

    fn held_mock(attestation: &watch::Receiver<Option<Attestation>>) -> Option<MockAttestation> {
        match attestation.borrow().clone() {
            Some(Attestation::Mock(mock)) => Some(mock),
            _ => None,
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
    fn unique_peer_id() -> ParticipantId {
        static NEXT: AtomicU32 = AtomicU32::new(1_000_000);
        ParticipantId::from_raw(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The counts of [`EVIDENCE_CHECKS`] for a peer, by evidence and result.
    fn recorded(peer_id: ParticipantId) -> BTreeMap<(String, String), f64> {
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

    fn expected_record(results: &[(&str, &str)]) -> BTreeMap<(String, String), f64> {
        results
            .iter()
            .map(|(evidence, result)| ((evidence.to_string(), result.to_string()), 1.0))
            .collect()
    }
}
