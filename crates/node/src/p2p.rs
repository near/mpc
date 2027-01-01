mod outgoing_queue;

use crate::log_throttle::{Decision, LogThrottle};
use crate::network::echo_tracker::{EchoStatus, EchoTracker};
use crate::primitives::Heartbeat;
use crate::{
    config::MpcConfig,
    metrics::networking_metrics::{
        self, INCOMING_CONNECTION, INCOMING_CONNECTIONS_REJECTED, MPC_P2P_TCP_WRITE_SIZE_BYTES,
        OUTGOING_CONNECTION, TLS_HANDSHAKES,
    },
    network::conn::{
        AllNodeConnectivities, ConnectionVersion, HasPeerNetworkProtocolVersion, NodeConnectivity,
        NodeConnectivityInterface, OptionSenderConnectionId, SenderConnectionId,
    },
    network::{
        constants::{MAX_MESSAGE_SIZE_BYTES, MESSAGE_READ_TIMEOUT_DURATION},
        handshake::{self, DialerData, HandshakeOutcome, ListenerData, MIN_EXPECTED_CONNECTION_ID},
        wire_format::{MpcMessageKind, Packet},
        {MeshNetworkTransportReceiver, MeshNetworkTransportSender, SendError},
    },
    primitives::{
        MpcMessage, MpcPeerMessage, ParticipantId, PeerConnectedPeersInfo,
        PeerIndexerHeightMessage, PeerMessage,
    },
    protocol_version::{CURRENT_PROTOCOL_VERSION, NetworkProtocolVersion},
    tracking::{self, AutoAbortTask, AutoAbortTaskCollection},
};
use anyhow::{Context, anyhow};
use async_trait::async_trait;
use borsh::BorshDeserialize;
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures::{SinkExt, StreamExt};
use outgoing_queue::{OutgoingQueue, OutgoingQueueReceiver};
use rustls::{ClientConfig, CommonState};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::io::AsyncWriteExt;
use tokio::time::{Instant, MissedTickBehavior};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::mpsc::{self, UnboundedReceiver},
    time,
};
use tokio_rustls::{TlsAcceptor, client::TlsStream};
use tokio_util::{
    codec::{Decoder, Framed, LengthDelimitedCodec},
    sync::CancellationToken,
    time::FutureExt,
};

/// Disables Nagle's algorithm, by setting TCP_NODELAY to true.
/// This will send small packets immediately, reducing latency for node messages at
///  the cost of higher packet overhead.
const TCP_NODELAY: bool = true;

const TCP_CONNECTION_KEEPALIVE_DELAY: std::time::Duration = std::time::Duration::from_secs(3);
const TCP_CONNECTION_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);
const TCP_CONNECTION_RETRIES: u32 = 3;

const PING_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
const ECHO_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

type FrameHeader = u32;
const FRAME_HEADER_SIZE_BYTES: usize = size_of::<FrameHeader>();

/// TCP_USER_TIMEOUT: Maximum time that transmitted data may remain
/// unacknowledged before TCP will forcibly close the connection.
/// This is critical for detecting half-open connections during active writes.
/// Set to 30 seconds to detect when peer stops ACKing our writes.
/// Supported on Linux
#[cfg(target_os = "linux")]
const TCP_USER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Timeout for individual write operations to detect if writes are hanging.
const WRITE_OPERATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Maximum time to complete the TLS handshake on an accepted incoming
/// connection. Without this bound, a peer that opens the TCP connection but
/// never sends a ClientHello would hang the accept task forever.
const TLS_ACCEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Max concurrent incoming connections per authenticated participant with headroom for stale ones that haven't timed out yet.
const MAX_CONCURRENT_CONNECTIONS_PER_PARTICIPANT: usize = 4;

const TLS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Implements MeshNetworkTransportSender for sending messages over a TLS-based
/// mesh network.
pub struct TlsMeshSender {
    my_id: ParticipantId,
    participants: Vec<ParticipantId>,
    connections: HashMap<ParticipantId, Arc<PersistentConnection>>,
    connectivities: Arc<AllNodeConnectivities<OutgoingConnection, IncomingConnectionInfo>>,
}

/// Implements MeshNetworkTransportReceiver.
pub struct TlsMeshReceiver {
    receiver: UnboundedReceiver<PeerMessage>,
    _incoming_connections_task: AutoAbortTask<()>,
}

/// Tracks how many incoming connections are currently open from each authenticated participant.
#[derive(Default)]
struct IncomingConnectionLimits {
    per_participant: HashMap<ParticipantId, Arc<tokio::sync::Semaphore>>,
}

impl IncomingConnectionLimits {
    fn new(participants: impl IntoIterator<Item = ParticipantId>) -> Self {
        let per_participant = participants
            .into_iter()
            .map(|participant_id| {
                (
                    participant_id,
                    Arc::new(tokio::sync::Semaphore::new(
                        MAX_CONCURRENT_CONNECTIONS_PER_PARTICIPANT,
                    )),
                )
            })
            .collect();
        Self { per_participant }
    }

    fn try_reserve(&self, peer_id: ParticipantId) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.per_participant
            .get(&peer_id)?
            .clone()
            .try_acquire_owned()
            .ok()
    }
}

/// Maps public keys to participant IDs. Used to identify incoming connections.
#[derive(Default)]
struct ParticipantIdentities {
    key_to_participant_id: HashMap<VerifyingKey, ParticipantId>,
}

/// A retrying connection that will automatically reconnect if the TCP
/// connection is broken.
struct PersistentConnection {
    target_participant_id: ParticipantId,
    connectivity: Arc<NodeConnectivity<OutgoingConnection, IncomingConnectionInfo>>,
    // The task that loops to connect to the target. When `PersistentConnection`
    // is dropped, this task is aborted. The task owns any active connection,
    // so dropping it also frees any connection currently alive.
    _task: AutoAbortTask<()>,
}

struct EchoLiveness {
    _task: AutoAbortTask<()>,
    ack_sender: mpsc::Sender<Heartbeat>,
}

struct Liveness {
    /// Task that periodically sends a Ping message to the other side. It does
    /// not expect a Pong, it simply keeps the connection alive (so we can
    /// quickly detect if the connection is broken).
    _keepalive_task: AutoAbortTask<()>,
    /// Handles echo and echo_acks
    echo: Option<EchoLiveness>,
}

/// State for a single TLS/TCP connection to one participant. We only ever send
/// messages through this connection, so there is nothing to handle receiving.
/// Dropping this struct will automatically close the connection.
struct OutgoingConnection {
    /// Used to send messages via the connection.
    queue: OutgoingQueue,
    /// Task that reads messages from the queue (other side of `queue`) and
    /// sends it over the TLS connection. This task owns the connection, so
    /// dropping it closes the connection.
    _sender_task: AutoAbortTask<()>,
    liveness: Liveness,
    /// This is cancelled when the connection is closed. Used to wait for the
    /// connection to close.
    closed: CancellationToken,
    peer_network_protocol_version: NetworkProtocolVersion,
}

impl HasPeerNetworkProtocolVersion for OutgoingConnection {
    fn peer_network_protocol_version(&self) -> NetworkProtocolVersion {
        self.peer_network_protocol_version
    }
}

/// Simple structure to cancel the CancellationToken when dropped.
struct DropToCancel(CancellationToken);

impl Drop for DropToCancel {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Packet {
    fn message_type_label(&self) -> &'static str {
        match &self {
            Packet::Ping => networking_metrics::PING_MESSAGE,
            Packet::IndexerHeight(_) => networking_metrics::INDEXER_HEIGHT_MESSAGE,
            Packet::ConnectedPeersInfo(_) => networking_metrics::CONNECTED_PEERS_MESSAGE,
            Packet::MpcMessage(MpcMessage { kind, .. }) => match kind {
                MpcMessageKind::Start(_) => networking_metrics::MPC_START_MESSAGE,
                MpcMessageKind::Computation(_) => networking_metrics::MPC_COMPUTATION_MESSAGE,
                MpcMessageKind::Abort(_) => networking_metrics::MPC_ABORT_MESSAGE,
                MpcMessageKind::Success => networking_metrics::MPC_SUCCESS_MESSAGE,
            },
            Packet::Echo(_) => networking_metrics::ECHO_MESSAGE,
            Packet::EchoAck(_) => networking_metrics::ECHO_ACK_MESSAGE,
        }
    }
}

fn peer_supports_echo(version: NetworkProtocolVersion) -> bool {
    let echo = Packet::Echo(Heartbeat {
        nonce: Default::default(),
    });
    version.supports(echo.min_protocol_version())
}

fn max_outstanding_echoes(interval: Duration, deadline: Duration) -> usize {
    usize::try_from(deadline.as_secs() / interval.as_secs())
        .unwrap_or_default()
        .saturating_add(2)
}

impl OutgoingConnection {
    /// Both sides of the connection must complete handshake within this time, or else
    /// the connection is considered not successful.
    const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    /// Maximum time to establish the TCP connection and complete the TLS
    /// handshake. Without this bound, a middlebox that accepts the TCP
    /// connection but never sends a byte back would hang the dial — and the
    /// persistent-connection retry loop awaiting it — forever.
    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Makes a TLS/TCP connection to the given address, authenticating the
    /// other side as the given participant.
    async fn new(
        client_config: Arc<ClientConfig>,
        target_address: &str,
        target_participant_id: ParticipantId,
        participant_identities: &ParticipantIdentities,
        sender_connection_id: u32,
    ) -> anyhow::Result<OutgoingConnection> {
        let mut tls_stream = Self::connect_tls(client_config, target_address).await?;
        let peer_id =
            Self::verify_expected_peer(&tls_stream, participant_identities, target_participant_id)?;
        record_tls_handshake(tls_stream.get_ref().1, peer_id, OUTGOING_CONNECTION);

        tracing::info!("performing P2P handshake with: {:?}", target_address);
        let peer_network_protocol_version =
            Self::negotiate_protocol(&mut tls_stream, sender_connection_id).await?;

        let (queue, receiver) = OutgoingQueue::new();
        let closed = CancellationToken::new();
        let liveness_failed = CancellationToken::new();
        let sender_task = tracking::spawn_checked(
            &format!("TLS connection to {}", target_participant_id),
            Self::run_sender_loop(
                tls_stream,
                receiver,
                peer_id,
                closed.clone(),
                liveness_failed.clone(),
            ),
        );
        let keepalive_task = tracking::spawn(
            &format!("ping keepalive task for {}", target_participant_id),
            run_ping_keepalive(queue.clone()),
        );
        // An older peer cannot parse `Echo`
        let echo = if peer_supports_echo(peer_network_protocol_version) {
            let interval = ECHO_INTERVAL;
            let deadline = WRITE_OPERATION_TIMEOUT.saturating_mul(2);
            let max_outstanding = max_outstanding_echoes(interval, deadline);
            let (ack_sender, ack_receiver) = mpsc::channel(max_outstanding);
            let echo_task = tracking::spawn(
                &format!("echo liveness task for {}", target_participant_id),
                run_echo_liveness(
                    queue.clone(),
                    EchoTracker::new(max_outstanding),
                    interval,
                    deadline,
                    ack_receiver,
                    peer_id,
                    liveness_failed,
                ),
            );
            Some(EchoLiveness {
                _task: echo_task,
                ack_sender,
            })
        } else {
            None
        };

        Ok(OutgoingConnection {
            queue,
            _sender_task: sender_task,
            liveness: Liveness {
                _keepalive_task: keepalive_task,
                echo,
            },
            closed,
            peer_network_protocol_version,
        })
    }

    async fn connect_tls(
        client_config: Arc<ClientConfig>,
        target_address: &str,
    ) -> anyhow::Result<TlsStream<TcpStream>> {
        let tls_stream = time::timeout(Self::CONNECT_TIMEOUT, async {
            let tcp_stream = TcpStream::connect(target_address)
                .await
                .context("failed to establish tcp stream")?;
            let tcp_stream =
                configure_tcp_stream(tcp_stream).context("failed to configure tcp stream")?;

            tokio_rustls::TlsConnector::from(client_config)
                .connect("dummy".try_into().unwrap(), tcp_stream)
                .await
                .context("failed to establish tls stream")
        })
        .await
        .context("timed out establishing tls connection")??;
        Ok(tls_stream)
    }

    fn verify_expected_peer(
        tls_stream: &TlsStream<TcpStream>,
        participant_identities: &ParticipantIdentities,
        target_participant_id: ParticipantId,
    ) -> anyhow::Result<ParticipantId> {
        let peer_id = verify_peer_identity(tls_stream.get_ref().1, participant_identities)
            .context("verify server identity")?;
        if peer_id != target_participant_id {
            anyhow::bail!(
                "incorrect peer identity, expected {}, authenticated {}",
                target_participant_id,
                peer_id
            );
        }
        Ok(peer_id)
    }

    async fn negotiate_protocol(
        tls_stream: &mut TlsStream<TcpStream>,
        sender_connection_id: u32,
    ) -> anyhow::Result<NetworkProtocolVersion> {
        let connection_info = time::timeout(
            Self::HANDSHAKE_TIMEOUT,
            handshake::p2p_handshake_dialer(
                DialerData {
                    sender_connection_id,
                },
                tls_stream,
            ),
        )
        .await??;
        let peer_network_protocol_version = match connection_info {
            HandshakeOutcome::Unsupported(peer_version) => {
                shutdown_tls_stream(tls_stream).await;
                anyhow::bail!(
                    "peer runs unsupported protocol version. Their version {}, our version {:?}",
                    peer_version,
                    CURRENT_PROTOCOL_VERSION
                );
            }
            HandshakeOutcome::Dec2025(_) => {
                // a dialer concluding a successful handshake with a listening legacy node is
                // always assumed to be accepted
                NetworkProtocolVersion::Dec2025
            }
            HandshakeOutcome::Jan2026(handshake_data) => {
                if !handshake_data.is_accepted() {
                    tracing::warn!(
                        "peer is not accepting this connection attempt {:?}",
                        handshake_data
                    );
                    shutdown_tls_stream(tls_stream).await;
                    anyhow::bail!("connection not accepted: {:?}", handshake_data);
                }
                handshake_data.peer_network_protocol_version
            }
        };
        Ok(peer_network_protocol_version)
    }

    async fn run_sender_loop<T>(
        tls_stream: T,
        mut receiver: OutgoingQueueReceiver,
        peer_id: ParticipantId,
        closed: CancellationToken,
        liveness_failed: CancellationToken,
    ) -> anyhow::Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let mut framed_tls_stream = configure_framed_stream(tls_stream);
        let _drop_to_cancel = DropToCancel(closed);
        let mut sent_bytes: u64 = 0;
        let peer_id_string = peer_id.to_string();

        let result: anyhow::Result<()> = async {
            loop {
                tokio::select! {
                    data = receiver.recv() => {
                        let Some(data) = data else {
                            break;
                        };
                        let serialized = borsh::to_vec(&data)?;
                        let bytes = Bytes::from(serialized);
                        let payload_size = bytes.len();

                        tokio::select! {
                            biased;
                            _ = liveness_failed.cancelled() => {
                                return Err(anyhow::anyhow!(
                                    "liveness check failed during write operation"
                                ));
                            }
                            // Add timeout to write operations to detect if writes are hanging
                            // (e.g., due to half-open connection where peer stopped ACKing)
                            write_result = framed_tls_stream.send(bytes).timeout(WRITE_OPERATION_TIMEOUT) => {
                                match write_result {
                                    Ok(Ok(_)) => {},
                                    Ok(Err(e)) => return Err(e.into()),
                                    Err(_) => {
                                        return Err(anyhow::anyhow!(
                                            "write operation timed out after {}s (connection may be half-open)",
                                            WRITE_OPERATION_TIMEOUT.as_secs()
                                        ));
                                    }
                                }
                            }
                        }

                        let total_message_size_bytes: u64 = match FRAME_HEADER_SIZE_BYTES.checked_add(payload_size) {
                            Some(size) => size.try_into().unwrap_or_else(|_| {
                                    tracing::error!("total_message_size_bytes usize->u64 overflow: {size}");
                                    u64::MAX
                                }),
                            None => {
                                tracing::error!("total_message_size_bytes overflow: FRAME_HEADER_SIZE_BYTES({FRAME_HEADER_SIZE_BYTES}) + payload_size({payload_size})");
                                u64::MAX
                            }
                        };

                        let metric_labels = [
                            peer_id_string.as_str(),
                            OUTGOING_CONNECTION,
                            data.message_type_label(),
                        ];

                        MPC_P2P_TCP_WRITE_SIZE_BYTES
                            .with_label_values(&metric_labels)
                            .observe(total_message_size_bytes as f64);

                        sent_bytes = sent_bytes.checked_add(total_message_size_bytes).unwrap_or_else(|| {
                                tracing::error!("sent_bytes overflow: {sent_bytes} + {total_message_size_bytes}");
                                u64::MAX
                            });
                        tracking::set_progress(&format!("sent {} bytes", sent_bytes));
                    }
                    _ = liveness_failed.cancelled() => {
                        return Err(anyhow::anyhow!("liveness check failed"));
                    }
                    _ = futures::StreamExt::next(&mut framed_tls_stream) => {
                        // We do not expect any data from the other side. However,
                        // selecting on it will quickly return error if the connection
                        // is broken before we have data to send. That way we can
                        // immediately quit the loop as soon as the connection is broken
                        // (so we can reconnect).
                        break;
                    }
                }
            }
            anyhow::Ok(())
        }.await;

        // Peer closing without close_notify is normal in P2P networks (task aborts,
        // reconnections, process restarts). Treat it as a clean close, not an error.
        if let Err(err) = &result
            && is_tls_close_notify_error(err)
        {
            tracing::debug!(
                err = %err,
                peer_id = %peer_id,
                "peer closed connection without TLS close_notify"
            );
            return Ok(());
        }

        // Send TLS close_notify before dropping the connection so
        // the peer does not see an unexpected EOF.
        let mut tls_stream = framed_tls_stream.into_inner();
        shutdown_tls_stream(&mut tls_stream).await;

        result
    }

    async fn wait_for_close(&self) {
        self.closed.cancelled().await;
    }

    fn send_echo_ack(&self, heartbeat: Heartbeat) {
        let packet = Packet::EchoAck(heartbeat);
        if !self
            .peer_network_protocol_version
            .supports(packet.min_protocol_version())
        {
            return;
        }
        if let Err(err) = self.send(packet) {
            tracing::debug!(err = %err, "failed to send EchoAck");
        }
    }

    fn receive_echo_ack(&self, heartbeat: Heartbeat) {
        let Some(echo) = &self.liveness.echo else {
            return;
        };
        if let Err(err) = echo.ack_sender.try_send(heartbeat) {
            tracing::debug!(err = %err, "failed to forward EchoAck");
        }
    }

    fn send(&self, packet: Packet) -> anyhow::Result<()> {
        self.queue.send(packet)?;
        Ok(())
    }
}

async fn run_ping_keepalive(queue: OutgoingQueue) {
    loop {
        tokio::time::sleep(PING_KEEPALIVE_INTERVAL).await;
        if queue.send(Packet::Ping).is_err() {
            // The receiver side will be dropped when the sender task is
            // dropped (i.e. connection is closed).
            break;
        }
    }
}

async fn run_echo_liveness(
    queue: OutgoingQueue,
    mut echo_tracker: EchoTracker,
    interval: Duration,
    deadline: Duration,
    mut acks: mpsc::Receiver<Heartbeat>,
    peer_id: ParticipantId,
    liveness_failed: CancellationToken,
) {
    let peer = peer_id.to_string();
    let rtt_metric =
        networking_metrics::MPC_P2P_ECHO_RTT_SECONDS.with_label_values(&[peer.as_str()]);
    let outcome_count = |status: &EchoStatus| {
        networking_metrics::MPC_P2P_ECHOES
            .with_label_values(&[peer.as_str(), status.label()])
            .inc()
    };

    let mut echo_interval = time::interval_at(
        Instant::now()
            .checked_add(interval)
            .unwrap_or_else(Instant::now),
        interval,
    );
    // At most one echo per interval
    echo_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut unsent_log_throttle = LogThrottle::new(Duration::from_mins(1));
    let mut last_acked_nonce: u64 = 0;

    loop {
        tokio::select! {
            _ = echo_interval.tick() => {
                let now = Instant::now();
                let mut connection_dead = false;
                for status in echo_tracker.purge_expired(now) {
                    outcome_count(&status);
                    tracing::debug!(?status, "echo expired");
                    // a lost ack is fine if a newer one was acked
                    if let EchoStatus::Expired { nonce, .. } = status
                        && nonce > last_acked_nonce
                    {
                        connection_dead = true;
                    }
                }
                if connection_dead {
                    tracing::warn!(%peer_id, last_acked_nonce, "echo expired without newer ack, closing outgoing connection");
                    liveness_failed.cancel();
                    break;
                }
                match echo_tracker.register_echo(now, deadline) {
                    Ok(heartbeat) => {
                        unsent_log_throttle.reset();
                        if queue.send(Packet::Echo(heartbeat)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        if let Decision::Emit { observed } = unsent_log_throttle.check(now.into_std()) {
                            tracing::warn!(%err, observed, "echo not sent");
                        }
                    }
                }
            }
            ack = acks.recv() => {
                let Some(ack) = ack else {
                    break;
                };
                let status = echo_tracker.receive_ack(ack, Instant::now());
                outcome_count(&status);
                match status {
                    EchoStatus::Accepted { nonce, rtt } => {
                        last_acked_nonce = last_acked_nonce.max(nonce);
                        rtt_metric.observe(rtt.as_secs_f64());
                    }
                    EchoStatus::Expired { elapsed, .. } => {
                        rtt_metric.observe(elapsed.as_secs_f64());
                        tracing::debug!(?status, "echo ack arrived after deadline");
                    }
                    EchoStatus::Failed => tracing::debug!("ignoring unknown EchoAck"),
                }
            }
        }
    }
}

impl PersistentConnection {
    const CONNECTION_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

    fn send(
        &self,
        packet: Packet,
        connection_version: Option<ConnectionVersion>,
    ) -> Result<(), SendError> {
        let peer = self.target_participant_id;
        let conn = match connection_version {
            Some(expected) => self
                .connectivity
                .outgoing_connection_asserting(expected)
                .map_err(|source| SendError::ConnectionLost { peer, source })?,
            None => self
                .connectivity
                .any_outgoing_connection()
                .ok_or(SendError::PeerNotConnected(peer))?,
        };
        let version = conn.peer_network_protocol_version();
        if !version.supports(packet.min_protocol_version()) {
            return Err(SendError::PeerNotSupportingMessage { peer, version });
        }
        conn.send(packet)
            .map_err(|_| SendError::PeerNotConnected(peer))
    }
    const MIN_CONNECTION_ID: u32 = 0;

    pub fn new(
        client_config: Arc<ClientConfig>,
        my_id: ParticipantId,
        initial_target_address: String,
        target_participant_id: ParticipantId,
        participant_identities: Arc<ParticipantIdentities>,
        connectivity: Arc<NodeConnectivity<OutgoingConnection, IncomingConnectionInfo>>,
        resolve_address: impl Fn() -> Option<String> + Send + 'static,
    ) -> anyhow::Result<PersistentConnection> {
        let connectivity_clone = connectivity.clone();
        let task = tracking::spawn(
            &format!("Persistent connection to {}", target_participant_id),
            async move {
                let mut log_throttle = LogThrottle::new(Duration::from_mins(1));
                let mut connection_attempt = Self::MIN_CONNECTION_ID;
                loop {
                    // Re-resolve on every (re)connect so a peer URL update is picked up; only the
                    // next dial is affected, established connections are untouched.
                    let target_address =
                        resolve_address().unwrap_or_else(|| initial_target_address.clone());
                    let new_conn = match OutgoingConnection::new(
                        client_config.clone(),
                        &target_address,
                        target_participant_id,
                        &participant_identities,
                        connection_attempt,
                    )
                    .await
                    {
                        Ok(new_conn) => {
                            log_throttle.reset();
                            tracing::info!(
                                my_id = %my_id,
                                target_participant_id = %target_participant_id,
                                "outgoing connection established"
                            );

                            new_conn
                        }
                        Err(e) => {
                            let decision =
                                log_throttle.check(tokio::time::Instant::now().into_std());
                            match decision {
                                Decision::Suppress => {}
                                Decision::Emit { observed } => {
                                    tracing::info!(
                                        my_id = %my_id,
                                        target_participant_id = %target_participant_id,
                                        observed,
                                        error = %format_args!("{e:#}"),
                                        "could not connect",
                                    );
                                }
                            }
                            // Don't immediately retry, to avoid spamming the network with
                            // connection attempts.
                            tokio::time::sleep(Self::CONNECTION_RETRY_DELAY).await;
                            continue;
                        }
                    };
                    let new_conn = Arc::new(new_conn);
                    connectivity.set_outgoing_connection(&new_conn);
                    new_conn.wait_for_close().await;
                    connection_attempt = connection_attempt.wrapping_add(1);
                    // TODO(#1829): check if we can add a timeout
                }
            },
        );
        Ok(PersistentConnection {
            target_participant_id,
            connectivity: connectivity_clone,
            _task: task,
        })
    }
}

pub struct IncomingConnectionInfo {
    sender_connection_id: u32,
    peer_network_protocol_version: NetworkProtocolVersion,
}

impl SenderConnectionId for IncomingConnectionInfo {
    fn sender_connection_id(&self) -> u32 {
        self.sender_connection_id
    }
}

impl HasPeerNetworkProtocolVersion for IncomingConnectionInfo {
    fn peer_network_protocol_version(&self) -> NetworkProtocolVersion {
        self.peer_network_protocol_version
    }
}

/// Creates a mesh network using TLS over TCP for communication.
///
/// Peer addresses are fixed at the addresses in `config`. Use
/// [`new_tls_mesh_network_with_address_updates`] to let peers' addresses be updated live.
pub async fn new_tls_mesh_network(
    config: &MpcConfig,
    p2p_private_key: &ed25519_dalek::SigningKey,
) -> anyhow::Result<(
    impl MeshNetworkTransportSender + use<>,
    impl MeshNetworkTransportReceiver + use<>,
)> {
    new_tls_mesh_network_with_address_updates(config, p2p_private_key, |_| None).await
}

/// Like [`new_tls_mesh_network`], but `resolve_peer_address` is consulted on every (re)connect,
/// so a peer's URL change takes effect on the next dial without tearing down established
/// connections. Returning `None` falls back to the address in `config`. The participant set
/// (identities, count) must not change — that requires a restart upstream.
pub async fn new_tls_mesh_network_with_address_updates<F>(
    config: &MpcConfig,
    p2p_private_key: &ed25519_dalek::SigningKey,
    resolve_peer_address: F,
) -> anyhow::Result<(
    impl MeshNetworkTransportSender + use<F>,
    impl MeshNetworkTransportReceiver + use<F>,
)>
where
    F: Fn(ParticipantId) -> Option<String> + Clone + Send + Sync + 'static,
{
    let (server_config, client_config) = mpc_tls::tls::configure_tls(p2p_private_key)?;

    let my_port = config
        .participants
        .participants
        .iter()
        .find(|participant| participant.id == config.my_participant_id)
        .map(|participant| participant.port)
        .ok_or_else(|| anyhow!("My ID not found in participants"))?;

    tracing::info!("Preparing participant data.");
    // Prepare participant data.
    let mut participant_identities = ParticipantIdentities::default();
    let mut connections = HashMap::new();
    let connectivities = Arc::new(AllNodeConnectivities::<
        OutgoingConnection,
        IncomingConnectionInfo,
    >::new(
        config.my_participant_id,
        &config
            .participants
            .participants
            .iter()
            .map(|p| p.id)
            .collect::<Vec<_>>(),
    ));
    for participant in &config.participants.participants {
        if participant.id == config.my_participant_id {
            continue;
        }
        participant_identities
            .key_to_participant_id
            .insert(participant.p2p_public_key, participant.id);
    }
    let participant_identities = Arc::new(participant_identities);
    let client_config = Arc::new(client_config);
    for participant in &config.participants.participants {
        if participant.id == config.my_participant_id {
            continue;
        }
        let resolve_address = {
            let resolve_peer_address = resolve_peer_address.clone();
            let target_id = participant.id;
            move || resolve_peer_address(target_id)
        };
        connections.insert(
            participant.id,
            Arc::new(PersistentConnection::new(
                client_config.clone(),
                config.my_participant_id,
                format!("{}:{}", participant.address, participant.port),
                participant.id,
                participant_identities.clone(),
                connectivities.get(participant.id)?,
                resolve_address,
            )?),
        );
    }

    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

    let incoming_connection_limits = Arc::new(IncomingConnectionLimits::new(
        participant_identities
            .key_to_participant_id
            .values()
            .copied(),
    ));

    let (message_sender, message_receiver) = mpsc::unbounded_channel();
    let tcp_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(0, 0, 0, 0),
        my_port,
    )))
    .await
    .context("TCP bind")?;

    let connectivities_clone = connectivities.clone();
    let my_id = config.my_participant_id;
    tracing::info!("Spawning incoming connections handler.");
    let incoming_connections_task =
        tracking::spawn("incoming connection handler tls mesh network", async move {
            let mut tasks = AutoAbortTaskCollection::new();
            run_accept_loop(listener_accept_stream(tcp_listener), |tcp_stream| {
                tasks.spawn_checked::<_, ()>(
                    "new connection handler tls mesh network",
                    incoming_connection_handler(
                        message_sender.clone(),
                        connectivities_clone.clone(),
                        tcp_stream,
                        tls_acceptor.clone(),
                        participant_identities.clone(),
                        my_id,
                        incoming_connection_limits.clone(),
                    ),
                );
            })
            .await;
        });

    let sender = TlsMeshSender {
        my_id: config.my_participant_id,
        participants: config
            .participants
            .participants
            .iter()
            .map(|p| p.id)
            .collect(),
        connections,
        connectivities,
    };

    let receiver = TlsMeshReceiver {
        receiver: message_receiver,
        _incoming_connections_task: incoming_connections_task,
    };

    Ok((sender, receiver))
}

async fn incoming_connection_handler(
    message_sender: tokio::sync::mpsc::UnboundedSender<PeerMessage>,
    connectivities: Arc<AllNodeConnectivities<OutgoingConnection, IncomingConnectionInfo>>,
    tcp_stream: TcpStream,
    tls_acceptor: TlsAcceptor,
    participant_identities: Arc<ParticipantIdentities>,
    my_id: ParticipantId,
    incoming_connection_limits: Arc<IncomingConnectionLimits>,
) -> anyhow::Result<()> {
    let tcp_stream = configure_tcp_stream(tcp_stream)?;
    let mut tls_stream = time::timeout(TLS_ACCEPT_TIMEOUT, tls_acceptor.accept(tcp_stream))
        .await
        .context("timed out accepting TLS connection")??;

    let peer_id = verify_peer_identity(tls_stream.get_ref().1, &participant_identities)?;
    record_tls_handshake(tls_stream.get_ref().1, peer_id, INCOMING_CONNECTION);
    tracking::set_progress(&format!("Authenticated as {}", peer_id));

    let Some(_connection_slot) = incoming_connection_limits.try_reserve(peer_id) else {
        tracing::debug!(
            peer_id = %peer_id,
            max = MAX_CONCURRENT_CONNECTIONS_PER_PARTICIPANT,
            "dropping incoming connection, participant at connection limit"
        );
        INCOMING_CONNECTIONS_REJECTED
            .with_label_values(&[peer_id.to_string().as_str()])
            .inc();
        shutdown_tls_stream(&mut tls_stream).await;
        return Ok(());
    };

    let peer = connectivities.get(peer_id)?;
    // If we have an existing connection, we require this connection attempt to
    // be newer than the existing connection (to avoid race conditions, c.f. github issue #1759).
    let min_expected_connection_id: u32 = match peer.sender_connection_id() {
        Some(existing_connection_id) => existing_connection_id.wrapping_add(1),
        None => MIN_EXPECTED_CONNECTION_ID,
    };

    let connection_info = time::timeout(
        OutgoingConnection::HANDSHAKE_TIMEOUT,
        handshake::p2p_handshake_listener(
            ListenerData {
                min_expected_connection_id,
            },
            &mut tls_stream,
        ),
    )
    .await??;
    let (sender_connection_id, peer_network_protocol_version) = match connection_info {
        HandshakeOutcome::Unsupported(peer_version) => {
            shutdown_tls_stream(&mut tls_stream).await;
            anyhow::bail!(
                "peer runs unsupported protocol version theirs={}, ours={}",
                peer_version,
                CURRENT_PROTOCOL_VERSION
            );
        }
        HandshakeOutcome::Dec2025(accepted) => {
            if !accepted {
                tracing::info!("Connection attempt {} <-- {} ignored", my_id, peer_id,);
                shutdown_tls_stream(&mut tls_stream).await;
                return Ok(());
            }
            (1, NetworkProtocolVersion::Dec2025)
        }
        HandshakeOutcome::Jan2026(connection_info) => {
            if !connection_info.is_accepted() {
                shutdown_tls_stream(&mut tls_stream).await;
                anyhow::bail!("Connection not accepted: {:?}", connection_info);
            } else {
                (
                    connection_info.sender_connection_id,
                    connection_info.peer_network_protocol_version,
                )
            }
        }
    };
    tracing::info!("Incoming {} <-- {} handshake succeeded", my_id, peer_id);
    let incoming_conn = Arc::new(IncomingConnectionInfo {
        sender_connection_id,
        peer_network_protocol_version,
    });
    if let Err(err) = connectivities
        .get(peer_id)?
        .set_incoming_connection(&incoming_conn)
    {
        tracing::info!("can't accept incoming connection: {}", err);
        shutdown_tls_stream(&mut tls_stream).await;
        return Ok(());
    }

    let mut received_bytes: u64 = 0;
    let mut framed_tls_stream_reader = configure_framed_stream(tls_stream);
    let peer_id_string = peer_id.to_string();

    let result: anyhow::Result<()> = async {
        loop {
            let payload_bytes = match framed_tls_stream_reader
                .next()
                .timeout(MESSAGE_READ_TIMEOUT_DURATION)
                .await?
            {
                Some(result) => result?,
                None => {
                    // Stream ended cleanly (peer closed connection).
                    return Ok(());
                }
            };

            let total_message_size_bytes: u64 = match FRAME_HEADER_SIZE_BYTES.checked_add(payload_bytes.len()) {
                Some(size) => size.try_into().unwrap_or_else(|_| {
                    tracing::error!("total_message_size_bytes usize->u64 overflow: {size}");
                    u64::MAX
                }),
                None => {
                    tracing::error!("total_message_size_bytes overflow: FRAME_HEADER_SIZE_BYTES({FRAME_HEADER_SIZE_BYTES}) + payload_size({})", payload_bytes.len());
                    u64::MAX
                }
            };

            let packet =
                Packet::try_from_slice(&payload_bytes).context("Failed to deserialize packet")?;

            let message_label = packet.message_type_label();

            match packet {
                Packet::Ping => {
                    // Do nothing. Pings are just for TCP keepalive.
                },
                Packet::Echo(heartbeat) => {
                    if let Some(outgoing) = peer.any_outgoing_connection() {
                        outgoing.send_echo_ack(heartbeat);
                    }
                }
                Packet::EchoAck(heartbeat) => {
                    if let Some(outgoing) = peer.any_outgoing_connection() {
                        outgoing.receive_echo_ack(heartbeat);
                    }
                }
                Packet::MpcMessage(mpc_message) => {
                    message_sender.send(PeerMessage::Mpc(MpcPeerMessage {
                        from: peer_id,
                        message: mpc_message,
                    }))?;
                }
                Packet::IndexerHeight(message) => {
                    message_sender.send(PeerMessage::IndexerHeight(PeerIndexerHeightMessage {
                        from: peer_id,
                        message,
                    }))?;
                }
                Packet::ConnectedPeersInfo(info) => {
                    message_sender.send(PeerMessage::ConnectedPeersInfo(PeerConnectedPeersInfo {
                        from: peer_id,
                        info,
                    }))?;
                }
            }

            let metric_labels = [peer_id_string.as_str(), INCOMING_CONNECTION, message_label];

            MPC_P2P_TCP_WRITE_SIZE_BYTES
                .with_label_values(&metric_labels)
                .observe(total_message_size_bytes as f64);

            received_bytes = received_bytes.checked_add(total_message_size_bytes).unwrap_or_else(|| {
                tracing::error!("received_bytes overflow: {received_bytes} + {total_message_size_bytes}");
                u64::MAX
            });
            tracking::set_progress(&format!(
                "Received {} bytes from {}",
                received_bytes, peer_id
            ));
        }
    }
        .await;

    // Peer closing without close_notify is normal in P2P networks (task aborts,
    // reconnections, process restarts). Treat it as a clean close, not an error.
    if let Err(err) = &result
        && is_tls_close_notify_error(err)
    {
        tracing::debug!(
            err = %err,
            peer_id = %peer_id,
            "peer closed connection without TLS close_notify"
        );
        return Ok(());
    }

    // Send TLS close_notify before dropping the connection so
    // the peer does not see an unexpected EOF.
    let mut tls_stream = framed_tls_stream_reader.into_inner();
    shutdown_tls_stream(&mut tls_stream).await;

    result
}

/// Adapts a [`TcpListener`] into a [`Stream`](futures::Stream) of accepted connections, so that the
/// accept loop can be tested by substituting a fake stream of results.
fn listener_accept_stream(
    listener: TcpListener,
) -> impl futures::Stream<Item = std::io::Result<TcpStream>> {
    futures::stream::poll_fn(move |cx| {
        listener
            .poll_accept(cx)
            .map(|res| Some(res.map(|(stream, _)| stream)))
    })
}

/// Drives `accept_stream` to completion, dispatching each successful item to
/// `on_connection`. Errors are logged and the loop keeps running so the listener
/// task does not silently die on a transient accept failure.
async fn run_accept_loop<S>(
    accept_stream: impl futures::Stream<Item = std::io::Result<S>>,
    mut on_connection: impl FnMut(S),
) {
    let mut accept_stream = std::pin::pin!(accept_stream);
    while let Some(result) = accept_stream.next().await {
        match result {
            Ok(stream) => on_connection(stream),
            Err(err) => tracing::error!("error accepting tcp stream: {}", err),
        }
    }
}

/// Checks whether an error is caused by the peer closing the TLS connection
/// without sending a close_notify alert. This is expected in P2P networks
/// where connections are frequently torn down (task aborts, reconnections,
/// process restarts) and the peer may not get a chance to send close_notify.
///
/// TLS close_notify exists to prevent truncation attacks, but the
/// length-delimited framing layer ensures partial messages are never delivered
/// to the application — either a complete frame arrives or the read fails.
/// A missing close_notify is therefore indistinguishable from a normal
/// connection drop that the protocol already tolerates.
///
/// We check for both [`UnexpectedEof`](std::io::ErrorKind::UnexpectedEof) kind and the rustls-specific error
/// message to avoid accidentally suppressing unrelated EOF errors from
/// other I/O layers (e.g. LengthDelimitedCodec truncated frame headers).
fn is_tls_close_notify_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::UnexpectedEof
            && io_err.to_string().contains("close_notify")
        {
            return true;
        }
    }
    false
}

fn configure_tcp_stream(tcp_stream: TcpStream) -> anyhow::Result<TcpStream> {
    let socket = socket2::Socket::from(tcp_stream.into_std()?);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_CONNECTION_KEEPALIVE_DELAY)
        .with_interval(TCP_CONNECTION_RETRY_DELAY)
        .with_retries(TCP_CONNECTION_RETRIES);

    socket
        .set_tcp_keepalive(&keepalive)
        .context("failed to set TCP keepalive")?;
    socket
        .set_tcp_nodelay(TCP_NODELAY)
        .context("failed to enable `TCP_NODELAY`")?;

    // Set TCP_USER_TIMEOUT to detect half-open connections during active writes.
    // This ensures that if the peer stops ACKing our writes, the connection
    // will be closed after TCP_USER_TIMEOUT milliseconds.
    // socket2 handles platform detection - this is supported on Linux, Android, Fuchsia, etc.
    #[cfg(target_os = "linux")]
    {
        socket
            .set_tcp_user_timeout(Some(TCP_USER_TIMEOUT))
            .context("failed to set TCP_USER_TIMEOUT")?;
    }

    Ok(TcpStream::from_std(socket.into())?)
}

fn configure_framed_stream<T>(tls_stream: T) -> Framed<T, LengthDelimitedCodec>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    tokio_util::codec::LengthDelimitedCodec::builder()
        .max_frame_length(MAX_MESSAGE_SIZE_BYTES)
        .length_field_length(FRAME_HEADER_SIZE_BYTES)
        .new_codec()
        .framed(tls_stream)
}

async fn shutdown_tls_stream<T: AsyncWrite + Unpin>(tls_stream: &mut T) {
    match tls_stream.shutdown().timeout(TLS_SHUTDOWN_TIMEOUT).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(err = %err, "TLS shutdown failed"),
        Err(_) => tracing::debug!("TLS shutdown timed out"),
    }
}

fn verify_peer_identity(
    conn: &CommonState,
    participant_identities: &ParticipantIdentities,
) -> anyhow::Result<ParticipantId> {
    let public_key = mpc_tls::tls::extract_public_key(conn)?;
    let Some(peer_id) = participant_identities
        .key_to_participant_id
        .get(&public_key)
    else {
        anyhow::bail!("Connection with unknown public key");
    };
    Ok(*peer_id)
}

fn record_tls_handshake(conn: &CommonState, peer_id: ParticipantId, connection_direction: &str) {
    let key_exchange_group = conn.negotiated_key_exchange_group().map_or_else(
        || "unknown".to_string(),
        |group| format!("{:?}", group.name()),
    );
    tracing::debug!(
        %peer_id,
        connection_direction,
        key_exchange_group,
        "TLS handshake completed"
    );
    TLS_HANDSHAKES
        .with_label_values(&[
            peer_id.to_string().as_str(),
            connection_direction,
            key_exchange_group.as_str(),
        ])
        .inc();
}

#[async_trait::async_trait]
impl MeshNetworkTransportSender for TlsMeshSender {
    fn my_participant_id(&self) -> ParticipantId {
        self.my_id
    }

    fn all_participant_ids(&self) -> Vec<ParticipantId> {
        self.participants.clone()
    }

    fn connectivity(&self, participant_id: ParticipantId) -> Arc<dyn NodeConnectivityInterface> {
        self.connectivities
            .get(participant_id)
            .expect("connectivity is only queried for other participants of our participant set")
            .clone()
    }

    fn send(
        &self,
        recipient_id: ParticipantId,
        packet: Packet,
        connection_version: Option<ConnectionVersion>,
    ) -> Result<(), SendError> {
        self.connections
            .get(&recipient_id)
            .ok_or(SendError::PeerNotConnected(recipient_id))?
            .send(packet, connection_version)
    }

    async fn wait_for_ready(
        &self,
        required_ready_count: usize,
        peers_to_consider: &[ParticipantId],
    ) -> anyhow::Result<()> {
        self.connectivities
            .wait_for_ready(required_ready_count, peers_to_consider)
            .await;
        Ok(())
    }
}

#[async_trait]
impl MeshNetworkTransportReceiver for TlsMeshReceiver {
    async fn receive(&mut self) -> anyhow::Result<PeerMessage> {
        self.receiver
            .recv()
            .await
            .ok_or_else(|| anyhow!("Channel closed"))
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub mod testing {
    use crate::config::{MpcConfig, ParticipantInfo, ParticipantsConfig};
    use crate::primitives::ParticipantId;
    use ed25519_dalek::SigningKey;
    use near_account_id::AccountId;
    use rand::RngExt;
    pub use test_port_allocator::{NodeTestPorts, TestPorts};

    /// Each place that passes a port seed into [`generate_test_p2p_configs`] or
    /// `IntegrationTestSetup` should define a unique one here, so parallel
    /// tests never collide on ports.
    pub mod port_seed {
        use test_port_allocator::TestPorts;

        pub const P2P_BASIC_TEST: TestPorts = TestPorts::mpc_node_tests(1);
        pub const P2P_WAIT_FOR_READY_TEST: TestPorts = TestPorts::mpc_node_tests(2);
        pub const BASIC_CLUSTER_TEST: TestPorts = TestPorts::mpc_node_tests(3);
        pub const FAULTY_CLUSTER_TEST: TestPorts = TestPorts::mpc_node_tests(4);
        pub const KEY_RESHARING_SIMPLE_TEST: TestPorts = TestPorts::mpc_node_tests(5);
        pub const KEY_RESHARING_MULTISTAGE_TEST: TestPorts = TestPorts::mpc_node_tests(6);
        pub const KEY_RESHARING_SIGNATURE_BUFFERING_TEST: TestPorts = TestPorts::mpc_node_tests(7);
        pub const BASIC_MULTIDOMAIN_TEST: TestPorts = TestPorts::mpc_node_tests(8);
        pub const FAULTY_STUCK_INDEXER_TEST: TestPorts = TestPorts::mpc_node_tests(9);
        pub const RECOVERY_TEST: TestPorts = TestPorts::mpc_node_tests(10);
        pub const ONBOARDING_TEST: TestPorts = TestPorts::mpc_node_tests(11);
        pub const MIGRATION_WEBSERVER_SUCCESS_TEST: TestPorts = TestPorts::mpc_node_tests(12);
        pub const MIGRATION_WEBSERVER_FAILURE_TEST: TestPorts = TestPorts::mpc_node_tests(13);
        pub const MIGRATION_WEBSERVER_SUCCESS_TEST_GET_KEYSHARES: TestPorts =
            TestPorts::mpc_node_tests(14);
        pub const MIGRATION_WEBSERVER_SUCCESS_TEST_SET_KEYSHARES: TestPorts =
            TestPorts::mpc_node_tests(15);
        pub const MIGRATION_WEBSERVER_CHANGE_MIGRATION_INFO: TestPorts =
            TestPorts::mpc_node_tests(16);
        pub const BACKUP_CLI_WEBSERVER_GET_KEYSHARES: TestPorts = TestPorts::mpc_node_tests(17);
        pub const BACKUP_CLI_WEBSERVER_PUT_KEYSHARES: TestPorts = TestPorts::mpc_node_tests(18);
        pub const RECONNECTION_TEST: TestPorts = TestPorts::mpc_node_tests(19);
        pub const FOREIGN_CHAIN_POLICY_TEST: TestPorts = TestPorts::mpc_node_tests(20);
        pub const BACKUP_CLI_WEBSERVER_PUT_KEYSHARES_HOSTNAME: TestPorts =
            TestPorts::mpc_node_tests(21);
        pub const ASSET_GENERATION_SIGNING_CONTENTION_TEST: TestPorts =
            TestPorts::mpc_node_tests(22);
        pub const UPDATE_PARTICIPANT_URL_TEST: TestPorts = TestPorts::mpc_node_tests(23);
        pub const RECONSTRUCTION_THRESHOLD_AVAILABILITY_TEST: TestPorts =
            TestPorts::mpc_node_tests(24);
        pub const RECONSTRUCTION_THRESHOLD_RESHARING_TEST: TestPorts =
            TestPorts::mpc_node_tests(25);
        pub const MIGRATION_WEBSERVER_BACKUP_SERVED_TEST: TestPorts = TestPorts::mpc_node_tests(26);
        pub const MIGRATION_WEBSERVER_BACKUP_NOT_SERVED_TEST: TestPorts =
            TestPorts::mpc_node_tests(27);
        pub const MIGRATION_WEBSERVER_EMPTY_KEYSET_TEST: TestPorts = TestPorts::mpc_node_tests(28);
        pub const VERIFY_FOREIGN_TX_GATING_TEST: TestPorts = TestPorts::mpc_node_tests(29);
        pub const PEER_PROTOCOL_VERSION_TEST: TestPorts = TestPorts::mpc_node_tests(30);
        pub const VERIFY_FOREIGN_TX_RPC_QUORUM_TEST: TestPorts = TestPorts::mpc_node_tests(32);
        pub const TRIPLE_BATCH_SIZE_TEST: TestPorts = TestPorts::mpc_node_tests(33);
        pub const FOREIGN_CHAIN_REREGISTRATION_TEST: TestPorts = TestPorts::mpc_node_tests(34);
        pub const SLOW_PEER_LINK_TEST: TestPorts = TestPorts::mpc_node_tests(35);
        pub const ONE_WAY_LINK_INCOMING_TEST: TestPorts = TestPorts::mpc_node_tests(36);
        pub const ONE_WAY_LINK_OUTGOING_TEST: TestPorts = TestPorts::mpc_node_tests(37);
    }

    pub fn generate_test_p2p_configs(
        participant_accounts: &[AccountId],
        governance_threshold: usize,
        // this is a hack to make sure that when tests run in parallel, they don't
        // collide on the same port.
        ports: &TestPorts,
        rng: &mut impl rand::CryptoRng,
    ) -> anyhow::Result<Vec<(MpcConfig, SigningKey)>> {
        let p2p_keypairs = participant_accounts
            .iter()
            .map(|_account_id| SigningKey::generate(rng))
            .collect::<Vec<_>>();
        let mut participants = Vec::new();
        for (i, (participant_account, p2p_signing_key)) in participant_accounts
            .iter()
            .zip(p2p_keypairs.iter())
            .enumerate()
        {
            participants.push(ParticipantInfo {
                id: ParticipantId::from_raw(rng.random()),
                address: "127.0.0.1".to_string(),
                port: ports.p2p_port(i),
                p2p_public_key: p2p_signing_key.verifying_key(),
                near_account_id: participant_account.clone(),
            });
        }

        let mut configs = Vec::new();
        for (i, singing_key) in p2p_keypairs.into_iter().enumerate() {
            let participants = ParticipantsConfig {
                threshold: governance_threshold as u64,
                participants: participants.clone(),
            };

            let mpc_config = MpcConfig {
                my_participant_id: participants.participants[i].id,
                participants,
            };
            configs.push((mpc_config, singing_key));
        }

        Ok(configs)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{
        ECHO_INTERVAL, EchoLiveness, IncomingConnectionInfo, IncomingConnectionLimits, Liveness,
        MAX_CONCURRENT_CONNECTIONS_PER_PARTICIPANT, OutgoingConnection, ParticipantIdentities,
        PersistentConnection, WRITE_OPERATION_TIMEOUT, configure_framed_stream,
        incoming_connection_handler, max_outstanding_echoes, outgoing_queue::OutgoingQueue,
        run_echo_liveness,
    };
    use crate::metrics::networking_metrics;
    use crate::network::echo_tracker::{EchoStatus, EchoTracker};
    use crate::p2p;
    use crate::primitives::Heartbeat;
    use crate::{
        config::MpcConfig,
        metrics::networking_metrics::{INCOMING_CONNECTION, TLS_HANDSHAKES},
        network::{
            conn::{AllNodeConnectivities, ConnectionVersion, NodeConnectivity},
            handshake::{self, DialerData, MIN_EXPECTED_CONNECTION_ID},
            wire_format::{EcdsaTaskId, MpcTaskId, Packet},
            {MeshNetworkTransportReceiver, MeshNetworkTransportSender},
        },
        p2p::testing::port_seed,
        primitives::{
            ChannelId, ConnectedPeersInfo, MpcMessage, MpcStartMessage, ParticipantId, PeerMessage,
            UniqueId,
        },
        protocol_version::{CURRENT_PROTOCOL_VERSION, NetworkProtocolVersion},
        tracking::{self, testing},
    };
    use bytes::Bytes;
    use ed25519_dalek::SigningKey;
    use futures::{FutureExt, SinkExt};
    use mpc_primitives::{AttemptId, EpochId, KeyEventId, domain::DomainId};
    use mpc_tls::tls;
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use rustls::ClientConfig;
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use tokio::io::{copy, copy_bidirectional, duplex, sink};
    use tokio::sync::mpsc::error::TryRecvError;
    use tokio::task::yield_now;
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        sync::mpsc,
        task::JoinHandle,
        time,
    };
    use tokio_rustls::TlsAcceptor;
    use tokio_util::sync::CancellationToken;

    #[tokio::test]
    #[test_log::test]
    async fn test_basic_tls_mesh_network() {
        let mut rng = StdRng::seed_from_u64(42);
        let configs = p2p::testing::generate_test_p2p_configs(
            &["test0".parse().unwrap(), "test1".parse().unwrap()],
            2,
            &port_seed::P2P_BASIC_TEST,
            &mut rng,
        )
        .unwrap();
        let participant0 = configs[0].0.my_participant_id;
        let participant1 = configs[1].0.my_participant_id;

        let all_participants = [participant0, participant1];

        testing::start_root_task_with_periodic_dump(async move {
            let (sender0, mut receiver0) =
                super::new_tls_mesh_network(&configs[0].0, &configs[0].1)
                    .await
                    .unwrap();
            let (sender1, mut receiver1) =
                super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                    .await
                    .unwrap();

            sender0.wait_for_ready(2, &all_participants).await.unwrap();
            sender1.wait_for_ready(2, &all_participants).await.unwrap();

            for _ in 0..100 {
                // TODO: adjust test
                let domain_id = rng.random();
                let epoch_id = rng.random();
                let n_attempts = rng.random::<u64>() % 100;
                let mut attempt_id = AttemptId::new();
                for _ in 0..n_attempts {
                    attempt_id = attempt_id.next();
                }
                let channel_id = ChannelId(UniqueId::generate(participant0));
                let key_id =
                    KeyEventId::new(EpochId::new(epoch_id), DomainId(domain_id), attempt_id);
                let msg0to1 = MpcMessage {
                    channel_id,
                    kind: crate::network::wire_format::MpcMessageKind::Start(MpcStartMessage {
                        task_id: MpcTaskId::EcdsaTaskId(EcdsaTaskId::KeyResharing {
                            key_event: key_id,
                        }),
                        participants: vec![participant0, participant1],
                    }),
                };
                sender0
                    .send(
                        participant1,
                        Packet::MpcMessage(msg0to1.clone()),
                        Some(sender0.connectivity(participant1).connection_version()),
                    )
                    .unwrap();
                let PeerMessage::Mpc(msg) = receiver1.receive().await.unwrap() else {
                    panic!("Expected MPC message");
                };
                assert_eq!(msg.from, participant0);
                assert_eq!(msg.message, msg0to1);

                let msg1to0 = MpcMessage {
                    channel_id,
                    kind: crate::network::wire_format::MpcMessageKind::Abort("test".to_owned()),
                };
                sender1
                    .send(
                        participant0,
                        Packet::MpcMessage(msg1to0.clone()),
                        Some(sender1.connectivity(participant0).connection_version()),
                    )
                    .unwrap();

                let PeerMessage::Mpc(msg) = receiver0.receive().await.unwrap() else {
                    panic!("Expected MPC message");
                };
                assert_eq!(msg.from, participant1);
                assert_eq!(msg.message, msg1to0);
            }
        })
        .await;
    }

    #[tokio::test]
    #[test_log::test]
    async fn tls_mesh_network__should_record_peer_protocol_version_after_handshake() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let configs = p2p::testing::generate_test_p2p_configs(
            &["test0".parse().unwrap(), "test1".parse().unwrap()],
            2,
            &port_seed::PEER_PROTOCOL_VERSION_TEST,
            &mut rng,
        )
        .unwrap();
        let participant0 = configs[0].0.my_participant_id;
        let participant1 = configs[1].0.my_participant_id;
        let all_participants = [participant0, participant1];

        testing::start_root_task_with_periodic_dump(async move {
            let (sender0, _receiver0) = super::new_tls_mesh_network(&configs[0].0, &configs[0].1)
                .await
                .unwrap();
            assert_eq!(
                sender0
                    .connectivity(participant1)
                    .peer_network_protocol_version(),
                None
            );
            let (sender1, _receiver1) = super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                .await
                .unwrap();

            // When
            sender0.wait_for_ready(2, &all_participants).await.unwrap();
            sender1.wait_for_ready(2, &all_participants).await.unwrap();

            // Then
            assert_eq!(
                sender0
                    .connectivity(participant1)
                    .peer_network_protocol_version(),
                Some(CURRENT_PROTOCOL_VERSION)
            );
            assert_eq!(
                sender1
                    .connectivity(participant0)
                    .peer_network_protocol_version(),
                Some(CURRENT_PROTOCOL_VERSION)
            );
        })
        .await;
    }

    fn all_alive_participant_ids(sender: &impl MeshNetworkTransportSender) -> Vec<ParticipantId> {
        let mut result = Vec::new();
        for participant in sender.all_participant_ids() {
            if participant == sender.my_participant_id() {
                continue;
            }
            if sender
                .connectivity(participant)
                .is_bidirectionally_connected()
            {
                result.push(participant);
            }
        }
        result.push(sender.my_participant_id());
        result.sort();
        result
    }

    #[tokio::test]
    #[test_log::test]
    async fn test_wait_for_ready() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut configs = p2p::testing::generate_test_p2p_configs(
            &[
                "test0".parse().unwrap(),
                "test1".parse().unwrap(),
                "test2".parse().unwrap(),
                "test3".parse().unwrap(),
            ],
            4,
            &port_seed::P2P_WAIT_FOR_READY_TEST,
            &mut rng,
        )
        .unwrap();

        let all_participants = |mpc_config: &MpcConfig| {
            mpc_config
                .participants
                .participants
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>()
        };

        // Make node 3 use the wrong address for the 0th node. All connections should work
        // except from 3 to 0.
        configs[3].0.participants.participants[0].address = "169.254.1.1".to_owned();
        testing::start_root_task_with_periodic_dump(async move {
            let (sender0, _receiver0) = super::new_tls_mesh_network(&configs[0].0, &configs[0].1)
                .await
                .unwrap();
            let (sender1, receiver1) = super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                .await
                .unwrap();
            let (sender2, _receiver2) = super::new_tls_mesh_network(&configs[2].0, &configs[2].1)
                .await
                .unwrap();
            let (sender3, _receiver3) = super::new_tls_mesh_network(&configs[3].0, &configs[3].1)
                .await
                .unwrap();

            let all_participants0 = &all_participants(&configs[0].0);
            let all_participants1 = &all_participants(&configs[1].0);
            let all_participants2 = &all_participants(&configs[2].0);
            let all_participants3 = &all_participants(&configs[3].0);

            sender1.wait_for_ready(4, all_participants1).await.unwrap();
            sender2.wait_for_ready(4, all_participants2).await.unwrap();
            // Node 3 should not be able to connect to node 0, so if we wait for 4,
            // it should fail. This goes both ways (3 to 0 and 0 to 3).
            let _ = time::timeout(
                Duration::from_secs(1),
                sender0.wait_for_ready(4, all_participants0),
            )
            .await
            .unwrap_err();
            let _ = time::timeout(
                Duration::from_secs(1),
                sender3.wait_for_ready(4, all_participants3),
            )
            .await
            .unwrap_err();

            // But if we wait for 3, it should succeed.
            sender0.wait_for_ready(3, all_participants0).await.unwrap();
            sender3.wait_for_ready(3, all_participants3).await.unwrap();

            let ids: Vec<_> = configs[0]
                .0
                .participants
                .participants
                .iter()
                .map(|p| p.id)
                .collect();
            assert_eq!(
                all_alive_participant_ids(&sender0),
                sorted(&[ids[0], ids[1], ids[2]]),
            );
            assert_eq!(all_alive_participant_ids(&sender1), sorted(&ids));
            assert_eq!(all_alive_participant_ids(&sender2), sorted(&ids));
            assert_eq!(
                all_alive_participant_ids(&sender3),
                sorted(&[ids[1], ids[2], ids[3]]),
            );

            // Disconnect node 1. Other nodes should notice the change.
            drop((sender1, receiver1));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(
                all_alive_participant_ids(&sender0),
                sorted(&[ids[0], ids[2]])
            );
            assert_eq!(
                all_alive_participant_ids(&sender2),
                sorted(&[ids[0], ids[2], ids[3]])
            );
            assert_eq!(
                all_alive_participant_ids(&sender3),
                sorted(&[ids[2], ids[3]])
            );

            // Reconnect node 1. Other nodes should re-establish the connections.
            let (sender1, _receiver1) = super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                .await
                .unwrap();
            sender0.wait_for_ready(3, all_participants0).await.unwrap();
            sender1.wait_for_ready(4, all_participants1).await.unwrap();
            sender2.wait_for_ready(4, all_participants2).await.unwrap();
            sender3.wait_for_ready(3, all_participants3).await.unwrap();
            assert_eq!(
                all_alive_participant_ids(&sender0),
                sorted(&[ids[0], ids[1], ids[2]]),
            );
            assert_eq!(all_alive_participant_ids(&sender1), sorted(&ids));
            assert_eq!(all_alive_participant_ids(&sender2), sorted(&ids));
            assert_eq!(
                all_alive_participant_ids(&sender3),
                sorted(&[ids[1], ids[2], ids[3]]),
            );
        })
        .await;
    }

    fn sorted(ids: &[ParticipantId]) -> Vec<ParticipantId> {
        let mut ids = ids.to_vec();
        ids.sort();
        ids
    }

    #[rstest]
    #[case::older_peer(NetworkProtocolVersion::Sep2026, false)]
    #[case::current_peer(NetworkProtocolVersion::Oct2026, true)]
    #[case::newer_peer(NetworkProtocolVersion::Unknown(42), true)]
    #[tokio::test]
    async fn persistent_connection__should_send_connected_peers_only_to_peers_negotiating_oct2026(
        #[case] peer_version: NetworkProtocolVersion,
        #[case] expected_sent: bool,
    ) {
        // Given
        let (queue, mut packets) = OutgoingQueue::new();
        let connection = Arc::new(OutgoingConnection {
            queue,
            _sender_task: tokio::spawn(std::future::pending()).into(),
            liveness: Liveness {
                _keepalive_task: tokio::spawn(std::future::pending()).into(),
                echo: None,
            },
            closed: CancellationToken::new(),
            peer_network_protocol_version: peer_version,
        });
        let connectivity =
            Arc::new(NodeConnectivity::<OutgoingConnection, IncomingConnectionInfo>::new());
        connectivity.set_outgoing_connection(&connection);
        let persistent_connection = PersistentConnection {
            target_participant_id: ParticipantId::from_raw(1),
            connectivity,
            _task: tokio::spawn(std::future::pending()).into(),
        };

        // When
        let result = persistent_connection.send(
            Packet::ConnectedPeersInfo(ConnectedPeersInfo {
                peers: BTreeMap::from([(ParticipantId::from_raw(2), 7)]),
            }),
            None,
        );

        // Then
        assert_eq!(result.is_ok(), expected_sent);
        let sent = matches!(
            packets.recv().now_or_never(),
            Some(Some(Packet::ConnectedPeersInfo(_)))
        );
        assert_eq!(sent, expected_sent);
    }

    #[tokio::test]
    #[test_log::test]
    async fn test_receiver_does_not_accept_new_connection_if_connected() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut configs = p2p::testing::generate_test_p2p_configs(
            &["test0".parse().unwrap(), "test1".parse().unwrap()],
            2,
            &port_seed::RECONNECTION_TEST,
            &mut rng,
        )
        .unwrap();

        let all_participants = |mpc_config: &MpcConfig| {
            mpc_config
                .participants
                .participants
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>()
        };
        testing::start_root_task_with_periodic_dump(async move {
            let (alice, _alice_receiver) =
                super::new_tls_mesh_network(&configs[0].0, &configs[0].1)
                    .await
                    .unwrap();
            let (bob_initial, _bob_receiver) =
                super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                    .await
                    .unwrap();

            let participants = all_participants(&configs[0].0);
            assert_eq!(&participants, &all_participants(&configs[1].0));
            let alice_id = participants[0];
            let bob_id = participants[1];

            alice.wait_for_ready(2, &participants).await.unwrap();
            bob_initial.wait_for_ready(2, &participants).await.unwrap();

            assert!(alice.connectivity(bob_id).is_bidirectionally_connected());
            assert!(
                bob_initial
                    .connectivity(alice_id)
                    .is_bidirectionally_connected()
            );

            let alice_connection_versions = alice.connectivity(bob_id).connection_version();
            assert_eq!(
                alice_connection_versions,
                ConnectionVersion {
                    outgoing: 1,
                    incoming: 1
                }
            );
            let bob_initial_connection_versions =
                bob_initial.connectivity(alice_id).connection_version();
            assert_eq!(
                bob_initial_connection_versions,
                ConnectionVersion {
                    outgoing: 1,
                    incoming: 1
                }
            );

            configs[1].0.participants.participants[1].port =
                port_seed::RECONNECTION_TEST.p2p_port(2);
            let (bob_new, _bob_new_receiver) =
                super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                    .await
                    .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;

            // bob_new will never connect bidirectionally with Alice
            assert!(
                !bob_new
                    .connectivity(alice_id)
                    .is_bidirectionally_connected()
            );

            let bob_new_version = bob_new.connectivity(alice_id).connection_version();
            assert_eq!(
                bob_new_version,
                ConnectionVersion {
                    outgoing: 1,
                    incoming: 1
                }
            );
            assert!(
                bob_initial
                    .connectivity(alice_id)
                    .is_bidirectionally_connected()
            );
        })
        .await;
    }

    /// Regression test to ensure that
    /// the incoming-connections accept loop keeps running after an
    /// [`accept()`] error, including across a burst of consecutive errors as can
    /// happen under FD exhaustion or other transient conditions.
    #[tokio::test]
    async fn run_accept_loop__should_continue_after_accept_error() {
        // Given a stream that interleaves Errs and Oks, including a burst of
        // consecutive Errs before any Ok.
        fn err() -> std::io::Result<()> {
            Err(std::io::Error::other("simulated accept error"))
        }
        let accept_stream = futures::stream::iter([err(), err(), Ok(()), err(), Ok(())]);
        let (on_connection_tx, mut on_connection_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

        // When run_accept_loop is driven against that stream.
        super::run_accept_loop(accept_stream, move |_| {
            on_connection_tx.send(()).unwrap();
        })
        .await;

        // Then `on_connection` is invoked for every Ok in the stream, proving
        // the loop survived both the leading burst of Errs and the Err between
        // the two Oks. A final `None` confirms the loop also terminated cleanly
        // on stream end (i.e. dropped the sender) rather than getting stuck.
        assert_eq!(on_connection_rx.recv().await, Some(()));
        assert_eq!(on_connection_rx.recv().await, Some(()));
        assert_eq!(on_connection_rx.recv().await, None);
    }

    /// Spawns a listener that accepts TCP connections, reports each accept on
    /// the returned channel, and never sends a byte back (holding the streams
    /// open). This mimics a middlebox that ACKs the ClientHello but never
    /// responds, hanging the dialer's TLS handshake.
    async fn must_spawn_silent_listener() -> (String, mpsc::UnboundedReceiver<()>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = listener.local_addr().unwrap().to_string();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let listener_task = tokio::spawn(async move {
            let mut held_streams = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                accept_tx.send(()).unwrap();
                held_streams.push(stream);
            }
        });
        (target_address, accept_rx, listener_task)
    }

    async fn must_accept_silent_connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_address = listener.local_addr().unwrap();
        let client = TcpStream::connect(listen_address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    fn make_signing_key() -> SigningKey {
        SigningKey::generate(&mut StdRng::seed_from_u64(42))
    }

    fn make_client_config() -> Arc<ClientConfig> {
        let (_server_config, client_config) = tls::configure_tls(&make_signing_key()).unwrap();
        Arc::new(client_config)
    }

    fn make_tls_acceptor() -> TlsAcceptor {
        let (server_config, _client_config) = tls::configure_tls(&make_signing_key()).unwrap();
        TlsAcceptor::from(Arc::new(server_config))
    }

    // Paused tokio time makes CONNECT_TIMEOUT elapse instantly once the dial
    // hangs, so the test runs in milliseconds of real time.
    #[tokio::test(start_paused = true)]
    #[test_log::test]
    async fn outgoing_connection__should_fail_dial_when_peer_accepts_tcp_but_never_responds() {
        // Given a listener that accepts TCP connections but never responds.
        let (target_address, _accept_rx, listener_task) = must_spawn_silent_listener().await;

        // When dialing it (under an outer timeout so a regression fails the
        // test instead of hanging it).
        let result = time::timeout(
            Duration::from_mins(1),
            OutgoingConnection::new(
                make_client_config(),
                &target_address,
                ParticipantId::from_raw(1),
                &ParticipantIdentities::default(),
                0,
            ),
        )
        .await
        .expect("dial did not terminate within bounded time");

        // Then the dial fails with a timeout instead of hanging.
        let Err(error) = result else {
            panic!("dial unexpectedly succeeded");
        };
        assert!(
            format!("{error:#}").contains("timed out"),
            "unexpected error: {error:#}"
        );
        listener_task.abort();
    }

    #[tokio::test(start_paused = true)]
    #[test_log::test]
    async fn persistent_connection__should_keep_retrying_when_dial_attempt_hangs() {
        // Given a listener that accepts TCP connections but never responds.
        let (target_address, mut accept_rx, listener_task) = must_spawn_silent_listener().await;
        let client_config = make_client_config();
        let my_id = ParticipantId::from_raw(0);
        let target_id = ParticipantId::from_raw(1);

        testing::start_root_task_with_periodic_dump(async move {
            let connectivities =
                AllNodeConnectivities::<OutgoingConnection, IncomingConnectionInfo>::new(
                    my_id,
                    &[my_id, target_id],
                );

            // When a persistent connection keeps dialing that listener.
            let _connection = PersistentConnection::new(
                client_config,
                my_id,
                target_address,
                target_id,
                Arc::new(ParticipantIdentities::default()),
                connectivities.get(target_id).unwrap(),
                || None,
            )
            .unwrap();

            // Then each hung attempt times out and is retried, so the listener
            // keeps receiving fresh dial attempts.
            for _ in 0..3 {
                time::timeout(Duration::from_mins(2), accept_rx.recv())
                    .await
                    .expect("retry loop stopped dialing after a hung attempt")
                    .unwrap();
            }
        })
        .await;
        listener_task.abort();
    }

    /// A peer URL update must be picked up on the next reconnect without recreating the
    /// connection: the retry loop re-resolves the target address on every dial attempt.
    #[tokio::test(start_paused = true)]
    #[test_log::test]
    async fn persistent_connection__should_dial_new_address_after_resolver_update() {
        // Given
        let (addr_a, mut accept_a, task_a) = must_spawn_silent_listener().await;
        let (addr_b, mut accept_b, task_b) = must_spawn_silent_listener().await;
        let client_config = make_client_config();
        let my_id = ParticipantId::from_raw(0);
        let target_id = ParticipantId::from_raw(1);
        let (resolved_address_tx, resolved_address_rx) =
            tokio::sync::watch::channel(addr_a.clone());

        testing::start_root_task_with_periodic_dump(async move {
            let connectivities =
                AllNodeConnectivities::<OutgoingConnection, IncomingConnectionInfo>::new(
                    my_id,
                    &[my_id, target_id],
                );
            let resolve_address = move || Some(resolved_address_rx.borrow().clone());

            let _connection = PersistentConnection::new(
                client_config,
                my_id,
                "127.0.0.1:1".to_string(),
                target_id,
                Arc::new(ParticipantIdentities::default()),
                connectivities.get(target_id).unwrap(),
                resolve_address,
            )
            .unwrap();

            time::timeout(Duration::from_mins(2), accept_a.recv())
                .await
                .expect("should dial the initial address A")
                .unwrap();

            // When
            resolved_address_tx.send_replace(addr_b.clone());

            // Then
            time::timeout(Duration::from_mins(2), accept_b.recv())
                .await
                .expect("should dial the updated address B after the resolver update")
                .unwrap();
        })
        .await;
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test(start_paused = true)]
    #[test_log::test]
    async fn incoming_connection_handler__should_fail_accept_when_peer_never_starts_tls_handshake()
    {
        // Given
        let (tcp_stream, _silent_client) = must_accept_silent_connection().await;
        let tls_acceptor = make_tls_acceptor();
        let (message_sender, _message_receiver) = mpsc::unbounded_channel();
        let my_id = ParticipantId::from_raw(0);
        let connectivities = Arc::new(AllNodeConnectivities::<
            OutgoingConnection,
            IncomingConnectionInfo,
        >::new(my_id, &[my_id]));

        // When
        let result = time::timeout(
            Duration::from_mins(1),
            super::incoming_connection_handler(
                message_sender,
                connectivities,
                tcp_stream,
                tls_acceptor,
                Arc::new(ParticipantIdentities::default()),
                my_id,
                Arc::new(IncomingConnectionLimits::default()),
            ),
        )
        .await
        .expect("accept did not terminate within bounded time");

        // Then
        let Err(error) = result else {
            panic!("accept unexpectedly succeeded");
        };
        assert!(
            format!("{error:#}").contains("timed out"),
            "unexpected error: {error:#}"
        );
    }

    #[tokio::test]
    #[test_log::test]
    async fn incoming_connection_handler__should_close_connection_when_peer_connection_limit_is_reached()
     {
        testing::start_root_task_with_periodic_dump(async move {
            // Given
            let peer_id = ParticipantId::from_raw(1);
            let limits = Arc::new(IncomingConnectionLimits::new([peer_id]));
            let _held_slots: Vec<_> = (0..MAX_CONCURRENT_CONNECTIONS_PER_PARTICIPANT)
                .map(|_| limits.try_reserve(peer_id).unwrap())
                .collect();
            let (server_tcp, client_tcp) = must_accept_silent_connection().await;
            let _handler = spawn_incoming_connection_handler(peer_id, limits, server_tcp);

            // When
            let mut client = tokio_rustls::TlsConnector::from(make_client_config())
                .connect("dummy".try_into().unwrap(), client_tcp)
                .await
                .unwrap();

            // Then
            let mut buf = [0u8; 1];
            let bytes_read = time::timeout(
                OutgoingConnection::HANDSHAKE_TIMEOUT / 2,
                client.read(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(bytes_read, 0);
        })
        .await;
    }

    #[tokio::test]
    #[test_log::test]
    async fn incoming_connection_handler__should_count_tls_handshake_under_negotiated_key_exchange_group()
     {
        testing::start_root_task_with_periodic_dump(async move {
            // Given
            let peer_id = ParticipantId::from_raw(u32::MAX);
            let limits = Arc::new(IncomingConnectionLimits::new([peer_id]));
            let (server_tcp, client_tcp) = must_accept_silent_connection().await;
            let _handler = spawn_incoming_connection_handler(peer_id, limits, server_tcp);

            // When
            let mut client = tokio_rustls::TlsConnector::from(make_client_config())
                .connect("dummy".try_into().unwrap(), client_tcp)
                .await
                .unwrap();
            // The handler answers the p2p handshake only after it has recorded the TLS handshake.
            handshake::p2p_handshake_dialer(
                DialerData {
                    sender_connection_id: MIN_EXPECTED_CONNECTION_ID,
                },
                &mut client,
            )
            .await
            .unwrap();

            // Then
            let recorded_handshakes = TLS_HANDSHAKES
                .with_label_values(&[
                    peer_id.to_string().as_str(),
                    INCOMING_CONNECTION,
                    "X25519MLKEM768",
                ])
                .get();
            assert_eq!(recorded_handshakes, 1);
        })
        .await;
    }

    fn spawn_incoming_connection_handler(
        peer_id: ParticipantId,
        limits: Arc<IncomingConnectionLimits>,
        server_tcp: TcpStream,
    ) -> tracking::AutoAbortTask<anyhow::Result<()>> {
        let my_id = ParticipantId::from_raw(0);
        let mut participant_identities = ParticipantIdentities::default();
        participant_identities
            .key_to_participant_id
            .insert(make_signing_key().verifying_key(), peer_id);
        let connectivities = Arc::new(AllNodeConnectivities::<
            OutgoingConnection,
            IncomingConnectionInfo,
        >::new(my_id, &[my_id, peer_id]));
        let (message_sender, _message_receiver) = mpsc::unbounded_channel();
        tracking::spawn(
            "incoming connection handler",
            super::incoming_connection_handler(
                message_sender,
                connectivities,
                server_tcp,
                make_tls_acceptor(),
                Arc::new(participant_identities),
                my_id,
                limits,
            ),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn run_echo_liveness__should_cancel_liveness_when_echo_expires() {
        // Given
        let liveness_failed = CancellationToken::new();
        let peer_id = ParticipantId::from_raw(u32::MAX - 1);
        let (queue, mut receiver) = OutgoingQueue::new();
        let interval = ECHO_INTERVAL;
        let deadline = WRITE_OPERATION_TIMEOUT.saturating_mul(2);
        let max_outstanding = max_outstanding_echoes(interval, deadline);
        let (_ack_sender, ack_receiver) = mpsc::channel(max_outstanding);
        let task = tokio::spawn(run_echo_liveness(
            queue,
            EchoTracker::new(max_outstanding),
            interval,
            deadline,
            ack_receiver,
            peer_id,
            liveness_failed.clone(),
        ));
        let latest_gap = interval.saturating_add(Duration::from_millis(10));

        // When
        let mut last = time::Instant::now();
        let expected_echoes = usize::try_from(deadline.as_secs() / interval.as_secs())
            .unwrap()
            .saturating_add(1);
        for _ in 0..expected_echoes {
            assert!(matches!(receiver.recv().await, Some(Packet::Echo(_))));
            assert!(last.elapsed() <= latest_gap);
            last = time::Instant::now();
        }

        // Then
        assert!(receiver.recv().await.is_none());
        assert!(liveness_failed.is_cancelled());
        task.await.unwrap();

        let expired = networking_metrics::MPC_P2P_ECHOES
            .with_label_values(&[
                peer_id.to_string().as_str(),
                EchoStatus::Expired {
                    nonce: 0,
                    elapsed: Duration::ZERO,
                }
                .label(),
            ])
            .get();
        assert_eq!(expired, 1);
    }

    #[tokio::test]
    async fn incoming_connection_handler__should_reply_with_echo_ack_and_forward_received_acks() {
        testing::start_root_task_with_periodic_dump(async move {
            // Given
            let my_id = ParticipantId::from_raw(0);
            let peer_id = ParticipantId::from_raw(1);
            let limits = Arc::new(IncomingConnectionLimits::new([peer_id]));
            let (stream, client_stream) = must_accept_silent_connection().await;

            let mut participant_identities = ParticipantIdentities::default();
            participant_identities
                .key_to_participant_id
                .insert(make_signing_key().verifying_key(), peer_id);

            let connectivities = Arc::new(AllNodeConnectivities::<
                OutgoingConnection,
                IncomingConnectionInfo,
            >::new(my_id, &[my_id, peer_id]));

            let (queue, mut outgoing_packets) = OutgoingQueue::new();
            let (ack_sender, mut ack_receiver) = mpsc::channel(4);
            let outgoing_conn = Arc::new(OutgoingConnection {
                queue,
                _sender_task: tokio::spawn(std::future::pending()).into(),
                liveness: Liveness {
                    _keepalive_task: tokio::spawn(std::future::pending()).into(),
                    echo: Some(EchoLiveness {
                        _task: tokio::spawn(std::future::pending()).into(),
                        ack_sender,
                    }),
                },
                closed: CancellationToken::new(),
                peer_network_protocol_version: CURRENT_PROTOCOL_VERSION,
            });
            connectivities
                .get(peer_id)
                .unwrap()
                .set_outgoing_connection(&outgoing_conn);

            let (message_sender, mut message_receiver) = mpsc::unbounded_channel();
            let _handler = tracking::spawn(
                "incoming connection handler",
                incoming_connection_handler(
                    message_sender,
                    connectivities,
                    stream,
                    make_tls_acceptor(),
                    Arc::new(participant_identities),
                    my_id,
                    limits,
                ),
            );

            let mut client = tokio_rustls::TlsConnector::from(make_client_config())
                .connect("dummy".try_into().unwrap(), client_stream)
                .await
                .unwrap();
            handshake::p2p_handshake_dialer(
                DialerData {
                    sender_connection_id: MIN_EXPECTED_CONNECTION_ID,
                },
                &mut client,
            )
            .await
            .unwrap();
            let mut framed = configure_framed_stream(client);

            // When
            for packet in [
                Packet::Echo(Heartbeat { nonce: 1 }),
                Packet::EchoAck(Heartbeat { nonce: 2 }),
            ] {
                framed
                    .send(Bytes::from(borsh::to_vec(&packet).unwrap()))
                    .await
                    .unwrap();
            }

            // Then
            assert!(matches!(
                outgoing_packets.recv().await,
                Some(Packet::EchoAck(Heartbeat { nonce: 1 }))
            ));
            assert_eq!(ack_receiver.recv().await, Some(Heartbeat { nonce: 2 }));
            assert!(matches!(
                message_receiver.try_recv(),
                Err(TryRecvError::Empty)
            ));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_sender_loop__should_abort_stalled_write_when_liveness_fails() {
        // Given
        let stall_frame_size = 4;
        let ((client_stream, _stream), (queue, receiver)) =
            (duplex(stall_frame_size), OutgoingQueue::new());
        let (closed, liveness_failed) = (CancellationToken::new(), CancellationToken::new());
        let sender_task = tokio::spawn(OutgoingConnection::run_sender_loop(
            client_stream,
            receiver,
            ParticipantId::from_raw(1),
            closed.clone(),
            liveness_failed.clone(),
        ));
        queue.send(Packet::Ping).unwrap();
        yield_now().await;
        assert!(!sender_task.is_finished());
        assert!(!closed.is_cancelled());

        // When
        liveness_failed.cancel();

        // Then
        let result = time::timeout(Duration::from_secs(1), sender_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("liveness check failed during write operation")
        );
        assert!(closed.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn run_echo_liveness__should_not_fail_if_newer_echo_acked() {
        // Given
        let liveness_failed = CancellationToken::new();
        let peer_id = ParticipantId::from_raw(u32::MAX - 3);
        let (queue, mut receiver) = OutgoingQueue::new();
        let interval = ECHO_INTERVAL;
        let deadline = WRITE_OPERATION_TIMEOUT.saturating_mul(2);
        let max_outstanding = max_outstanding_echoes(interval, deadline);
        let (ack_sender, ack_receiver) = mpsc::channel(max_outstanding);
        let task = tokio::spawn(run_echo_liveness(
            queue,
            EchoTracker::new(max_outstanding),
            interval,
            deadline,
            ack_receiver,
            peer_id,
            liveness_failed.clone(),
        ));

        // When
        assert!(matches!(
            receiver.recv().await,
            Some(Packet::Echo(Heartbeat { nonce: 1 }))
        ));
        let second = receiver
            .recv()
            .await
            .and_then(|packet| match packet {
                Packet::Echo(heartbeat) => Some(heartbeat),
                _ => None,
            })
            .unwrap();
        assert_eq!(second, Heartbeat { nonce: 2 });
        ack_sender.send(second).await.unwrap();

        for expected_nonce in 3..=22 {
            let hb = receiver
                .recv()
                .await
                .and_then(|packet| match packet {
                    Packet::Echo(heartbeat) => Some(heartbeat),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                hb,
                Heartbeat {
                    nonce: expected_nonce
                }
            );
            ack_sender.send(hb).await.unwrap();
        }

        // Then
        assert!(!liveness_failed.is_cancelled());
        let expired = networking_metrics::MPC_P2P_ECHOES
            .with_label_values(&[
                peer_id.to_string().as_str(),
                EchoStatus::Expired {
                    nonce: 0,
                    elapsed: Duration::ZERO,
                }
                .label(),
            ])
            .get();
        assert_eq!(expired, 1);

        task.abort();
    }

    #[derive(Clone, Copy)]
    enum SeveredDirection {
        Incoming,
        Outgoing,
    }

    async fn must_spawn_severable_stream(target: String, cancel_token: CancellationToken) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut dialer, _)) = listener.accept().await {
                let mut stream = TcpStream::connect(&target).await.unwrap();
                let cancelled = (!cancel_token.is_cancelled()).then(|| cancel_token.clone());
                tokio::spawn(async move {
                    let Some(cancelled) = cancelled else {
                        let _ = copy_bidirectional(&mut dialer, &mut stream).await;
                        return;
                    };
                    tokio::select! {
                        _ = copy_bidirectional(&mut dialer, &mut stream) => return,
                        _ = cancelled.cancelled() => {}
                    }
                    drop(stream);
                    let _ = copy(&mut dialer, &mut sink()).await;
                });
            }
        });
        port
    }

    async fn must_eventually(condition: impl Fn() -> bool) {
        time::timeout(Duration::from_secs(60), async {
            while !condition() {
                time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap()
    }

    #[rstest]
    #[case::incoming(SeveredDirection::Incoming, port_seed::ONE_WAY_LINK_INCOMING_TEST)]
    #[case::outgoing(SeveredDirection::Outgoing, port_seed::ONE_WAY_LINK_OUTGOING_TEST)]
    #[tokio::test]
    #[test_log::test]
    async fn tls_mesh_network__should_restore_lost_one_way_connection_for_peer(
        #[case] direction: SeveredDirection,
        #[case] seed: p2p::testing::TestPorts,
    ) {
        // Reproduces scenario described in: https://github.com/near/mpc/issues/4514
        // Given
        let mut configs = p2p::testing::generate_test_p2p_configs(
            &["test0".parse().unwrap(), "test1".parse().unwrap()],
            2,
            &seed,
            &mut StdRng::seed_from_u64(0),
        )
        .unwrap();
        let a = configs[0].0.my_participant_id;
        let b = configs[1].0.my_participant_id;

        testing::start_root_task_with_periodic_dump(async move {
            let cancel_token = CancellationToken::new();
            match direction {
                SeveredDirection::Incoming => {
                    let a_port = configs[1].0.participants.participants[0].port;
                    configs[1].0.participants.participants[0].port = must_spawn_severable_stream(
                        format!("127.0.0.1:{a_port}"),
                        cancel_token.clone(),
                    )
                    .await;
                }
                SeveredDirection::Outgoing => {
                    let b_port = configs[0].0.participants.participants[1].port;
                    configs[0].0.participants.participants[1].port = must_spawn_severable_stream(
                        format!("127.0.0.1:{b_port}"),
                        cancel_token.clone(),
                    )
                    .await;
                }
            }

            let (node_a, _receiver_a) = super::new_tls_mesh_network(&configs[0].0, &configs[0].1)
                .await
                .unwrap();
            let (node_b, _receiver_b) = super::new_tls_mesh_network(&configs[1].0, &configs[1].1)
                .await
                .unwrap();
            node_a.wait_for_ready(2, &[a, b]).await.unwrap();
            node_b.wait_for_ready(2, &[a, b]).await.unwrap();

            let a_b = node_a.connectivity(b);
            let b_a = node_b.connectivity(a);
            let version_before = a_b.connection_version();

            // When
            cancel_token.cancel();

            // Then
            match direction {
                SeveredDirection::Incoming => {
                    must_eventually(|| !a_b.is_bidirectionally_connected()).await;
                    assert!(b_a.is_bidirectionally_connected());
                }
                SeveredDirection::Outgoing => {
                    must_eventually(|| !b_a.is_bidirectionally_connected()).await;
                    assert!(a_b.is_bidirectionally_connected());
                }
            }

            must_eventually(|| {
                let reconnected = match direction {
                    SeveredDirection::Incoming => {
                        a_b.connection_version().incoming > version_before.incoming
                    }
                    SeveredDirection::Outgoing => {
                        a_b.connection_version().outgoing > version_before.outgoing
                    }
                };
                reconnected
                    && a_b.is_bidirectionally_connected()
                    && b_a.is_bidirectionally_connected()
            })
            .await;
        })
        .await;
    }
}
