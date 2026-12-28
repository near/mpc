use crate::network::wire_format::Packet;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

/// Enqueues packets for one peer; the connection's sender task drains them through
/// [`OutgoingQueueReceiver`] and writes them to the TLS stream.
///
/// Control packets (pings, indexer heights, connected-peers info, echoes) skip ahead of queued MPC
/// messages. Peers decide whether we are alive from our indexer height, so a backlog of
/// computation traffic must not delay it. Packets in the same lane keep their order.
#[derive(Clone)]
pub(super) struct OutgoingQueue {
    control: UnboundedSender<Packet>,
    mpc: UnboundedSender<Packet>,
}

pub(super) struct OutgoingQueueReceiver {
    control: UnboundedReceiver<Packet>,
    mpc: UnboundedReceiver<Packet>,
}

impl OutgoingQueue {
    pub(super) fn new() -> (Self, OutgoingQueueReceiver) {
        let (control, control_receiver) = mpsc::unbounded_channel();
        let (mpc, mpc_receiver) = mpsc::unbounded_channel();
        (
            Self { control, mpc },
            OutgoingQueueReceiver {
                control: control_receiver,
                mpc: mpc_receiver,
            },
        )
    }

    pub(super) fn send(&self, packet: Packet) -> Result<(), ConnectionClosed> {
        let lane = match &packet {
            Packet::Ping
            | Packet::IndexerHeight(_)
            | Packet::ConnectedPeersInfo(_)
            | Packet::Echo(_)
            | Packet::EchoAck(_) => &self.control,
            Packet::MpcMessage(_) => &self.mpc,
        };
        lane.send(packet).map_err(|_| ConnectionClosed)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the outgoing connection is closed")]
pub(super) struct ConnectionClosed;

impl OutgoingQueueReceiver {
    /// Returns the next packet, control packets first, or `None` once every [`OutgoingQueue`]
    /// is dropped and both lanes are drained. Cancel safe.
    pub(super) async fn recv(&mut self) -> Option<Packet> {
        tokio::select! {
            biased;
            Some(packet) = self.control.recv() => Some(packet),
            Some(packet) = self.mpc.recv() => Some(packet),
            else => None,
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::OutgoingQueue;
    use crate::network::wire_format::{MpcMessageKind, Packet};
    use crate::primitives::{
        ChannelId, ConnectedPeersInfo, Heartbeat, IndexerHeightMessage, MpcMessage, ParticipantId,
        UniqueId,
    };
    use rstest::rstest;
    use std::collections::BTreeMap;

    fn mpc_packet(counter: u32) -> Packet {
        Packet::MpcMessage(MpcMessage {
            channel_id: ChannelId(UniqueId::new(ParticipantId::from_raw(0), 0, counter)),
            kind: MpcMessageKind::Success,
        })
    }

    fn encoded(packets: &[Packet]) -> Vec<Vec<u8>> {
        packets
            .iter()
            .map(|packet| borsh::to_vec(packet).unwrap())
            .collect()
    }

    #[rstest]
    #[case::ping(Packet::Ping)]
    #[case::indexer_height(Packet::IndexerHeight(IndexerHeightMessage { height: 0 }))]
    #[case::connected_peers_info(Packet::ConnectedPeersInfo(ConnectedPeersInfo{peers: BTreeMap::default()}))]
    #[case::echo(Packet::Echo(Heartbeat { nonce: Default::default() }))]
    #[case::echo_ack(Packet::EchoAck(Heartbeat { nonce: Default::default() }))]
    #[tokio::test]
    async fn outgoing_queue__should_deliver_control_packets_before_queued_mpc_messages(
        #[case] control_packet: Packet,
    ) {
        // Given
        let (queue, mut receiver) = OutgoingQueue::new();
        for counter in 0..3 {
            queue.send(mpc_packet(counter)).unwrap();
        }
        queue.send(control_packet.clone()).unwrap();

        // When
        let mut received = Vec::new();
        for _ in 0..4 {
            received.push(receiver.recv().await.unwrap());
        }

        // Then
        let expected = [control_packet, mpc_packet(0), mpc_packet(1), mpc_packet(2)];
        assert_eq!(encoded(&received), encoded(&expected));
    }

    #[tokio::test]
    async fn outgoing_queue__should_end_when_all_senders_are_dropped() {
        // Given
        let (queue, mut receiver) = OutgoingQueue::new();
        let clone = queue.clone();

        // When
        drop((queue, clone));

        // Then
        assert!(receiver.recv().await.is_none());
    }
}
