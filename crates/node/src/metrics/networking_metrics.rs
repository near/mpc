use std::sync::LazyLock;

use prometheus::{
    HistogramVec, IntCounterVec, IntGaugeVec, register_histogram_vec, register_int_counter_vec,
    register_int_gauge_vec,
};

pub(crate) const INCOMING_CONNECTION: &str = "incoming";
pub(crate) const OUTGOING_CONNECTION: &str = "outgoing";

pub(crate) const PING_MESSAGE: &str = "ping";
pub(crate) const ECHO_MESSAGE: &str = "echo";
pub(crate) const ECHO_ACK_MESSAGE: &str = "echo_ack";
pub(crate) const INDEXER_HEIGHT_MESSAGE: &str = "indexer_height";
pub(crate) const CONNECTED_PEERS_MESSAGE: &str = "connected_peers";
pub(crate) const MPC_START_MESSAGE: &str = "mpc_start";
pub(crate) const MPC_COMPUTATION_MESSAGE: &str = "mpc_computation";
pub(crate) const MPC_ABORT_MESSAGE: &str = "mpc_abort";
pub(crate) const MPC_SUCCESS_MESSAGE: &str = "mpc_success";

// TODO(#1852): remove this label. Don't reuse for new metrics.
const LABEL_MY_PARTICIPANT_ID: &str = "my_participant_id";
const LABEL_PEER_PARTICIPANT_ID: &str = "peer_participant_id";
const LABEL_CONNECTION_DIRECTION: &str = "connection_direction";
const LABEL_MESSAGE_TYPE: &str = "message_type";
const LABEL_KEY_EXCHANGE_GROUP: &str = "key_exchange_group";

// Conservative estimate of maximum transmission unit
// https://en.wikipedia.org/wiki/Maximum_transmission_unit
const MTU_BYTES: f64 = 1280.0;
const NETWORK_MESSAGE_SIZES_BYTES_BUCKETS: &[f64] = &[
    16.0,
    32.0,
    64.0,
    128.0,
    512.0,
    1024.0,
    // approx number of Packet
    MTU_BYTES,
    MTU_BYTES * 2.0,
    MTU_BYTES * 4.0,
    MTU_BYTES * 8.0,
    MTU_BYTES * 16.0,
    MTU_BYTES * 32.0,
    MTU_BYTES * 64.0,
    MTU_BYTES * 128.0,
    MTU_BYTES * 256.0,
    MTU_BYTES * 512.0,
    MTU_BYTES * 1024.0, // ~1.3MB
    MTU_BYTES * 2048.0, // ~2.6MiB
    MTU_BYTES * 4096.0, // ~5.2MB
];

pub(crate) static NETWORK_LIVE_CONNECTIONS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "mpc_network_live_connections",
        "Current state of the mesh network connections",
        &[LABEL_MY_PARTICIPANT_ID, LABEL_PEER_PARTICIPANT_ID],
    )
    .unwrap()
});

pub(crate) static MPC_P2P_TCP_WRITE_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "mpc_p2p_tcp_write_size_bytes",
        "Distribution of message sizes transmitted over P2P tcp connections",
        &[
            LABEL_PEER_PARTICIPANT_ID,
            LABEL_CONNECTION_DIRECTION,
            LABEL_MESSAGE_TYPE,
        ],
        NETWORK_MESSAGE_SIZES_BYTES_BUCKETS.to_vec()
    )
    .unwrap()
});

pub(crate) static INCOMING_CONNECTIONS_REJECTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "mpc_network_incoming_connections_rejected",
        "Connection dropped due to peer exceeding its' connection limit",
        &[LABEL_PEER_PARTICIPANT_ID],
    )
    .unwrap()
});

pub(crate) static TLS_HANDSHAKES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "mpc_p2p_tls_handshakes_total",
        "Completed P2P TLS handshakes by negotiated key exchange group",
        &[
            LABEL_PEER_PARTICIPANT_ID,
            LABEL_CONNECTION_DIRECTION,
            LABEL_KEY_EXCHANGE_GROUP,
        ],
    )
    .unwrap()
});

pub(crate) static MPC_P2P_ECHO_RTT_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    const ECHO_RTT_SECONDS_BUCKETS: &[f64] = &[
        0.01, 0.025, 0.05, 0.1, 0.2, 0.35, 0.5, // Healthy
        1.0, 2.0, 5.0, // Contention / Congestion
        10.0, 15.0, // Severe degradation
        20.0, // Deadline
    ];
    register_histogram_vec!(
        "mpc_p2p_echo_rtt_seconds",
        "RTT of an Echo/EchoAck with a peer",
        &[LABEL_PEER_PARTICIPANT_ID],
        ECHO_RTT_SECONDS_BUCKETS.to_vec()
    )
    .unwrap()
});

pub(crate) static MPC_P2P_ECHOES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    const LABEL_OUTCOME: &str = "outcome";
    register_int_counter_vec!(
        "mpc_p2p_echoes_total",
        "Echo outcomes per peer",
        &[LABEL_PEER_PARTICIPANT_ID, LABEL_OUTCOME],
    )
    .unwrap()
});
