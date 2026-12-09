use std::collections::HashMap;

#[cfg(test)]
use crate::protocol::internal;
use crate::{participants::Participant, protocol::MessageData};

/// A single received message during a protocol run
#[derive(Debug, PartialEq, Clone)]
struct ReceivedMessageSnapshot {
    from: Participant,
    message: MessageData,
}

impl ReceivedMessageSnapshot {
    fn new(from: Participant, message: MessageData) -> Self {
        Self { from, message }
    }
}

/// Registers a particular participant's view of the received messages
#[derive(Debug, Default, Clone)]
struct ParticipantSnapshot {
    snaps: Vec<ReceivedMessageSnapshot>,
    read_index: usize,
}

impl ParticipantSnapshot {
    fn push_received_message_snapshot(&mut self, snap: ReceivedMessageSnapshot) {
        self.snaps.push(snap);
    }

    fn push_message(&mut self, from: Participant, message: MessageData) {
        let snap = ReceivedMessageSnapshot::new(from, message);
        self.push_received_message_snapshot(snap);
    }

    fn read_next_message(&mut self) -> Option<(Participant, MessageData)> {
        if self.read_index >= self.snaps.len() {
            return None;
        }
        let message_snap = &self.snaps[self.read_index];
        self.read_index += 1;
        Some((message_snap.from, message_snap.message.clone()))
    }

    fn read_all_messages(&self) -> Option<Vec<(Participant, MessageData)>> {
        if self.snaps.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for snap in &self.snaps {
            out.push((snap.from, snap.message.clone()));
        }
        Some(out)
    }

    fn refresh_read_all(&mut self) {
        self.read_index = 0;
    }
}

/// Used to store the snapshot of all the messages sent during
/// the communication rounds of a certain protocol
pub struct ProtocolSnapshot {
    snapshots: HashMap<Participant, ParticipantSnapshot>,
}

impl ProtocolSnapshot {
    /// Creates an empty snapshot
    pub fn new_empty(participants: Vec<Participant>) -> Self {
        let snapshots = participants
            .into_iter()
            .map(|p| (p, ParticipantSnapshot::default()))
            .collect::<HashMap<_, _>>();
        Self { snapshots }
    }

    /// Adds a messages sent by a sender and to a receiver to the protocol snapshot
    pub fn push_message(
        &mut self,
        to: Participant,
        from: Participant,
        message: MessageData,
    ) -> Option<()> {
        self.snapshots
            .get_mut(&to)
            .map(|snapshot| snapshot.push_message(from, message))
    }

    /// Reads the next message stored in the snapshot of a particular participant given as input
    pub fn read_next_message_for_participant(
        &mut self,
        participant: Participant,
    ) -> Option<(Participant, MessageData)> {
        self.snapshots
            .get_mut(&participant)
            .and_then(ParticipantSnapshot::read_next_message)
    }

    /// Returns a vector of all received messages by a specific participant
    pub fn get_received_messages(
        &self,
        participant: &Participant,
    ) -> Option<Vec<(Participant, MessageData)>> {
        self.snapshots
            .get(participant)
            .and_then(ParticipantSnapshot::read_all_messages)
    }

    /// Refreshes the snapshots allowing reading them from the beginning
    pub fn refresh_read_all(&mut self) {
        for snapshot in self.snapshots.values_mut() {
            snapshot.refresh_read_all();
        }
    }

    /// Gives the number of participants that the current struct snapshotted
    pub fn number_of_participants(&self) -> usize {
        self.snapshots.len()
    }

    /// One line per message that each of `participants` received on the root shared channel,
    /// with its payload in hex, in the order received.
    #[cfg(test)]
    pub fn root_shared_channel_messages(&self, participants: &[Participant]) -> String {
        participants
            .iter()
            .flat_map(|to| {
                self.snapshots[to].snaps.iter().filter_map(move |snap| {
                    let (waitpoint, payload) =
                        internal::root_shared_channel_payload(&snap.message)?;
                    Some(format!(
                        "{} <- {}, waitpoint {waitpoint}: {}",
                        u32::from(*to),
                        u32::from(snap.from),
                        hex::encode(payload)
                    ))
                })
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::SigningShare;
    use crate::ecdsa::{
        KeygenOutput, Polynomial, Scalar, SignatureOption, Tweak,
        robust_ecdsa::{SignArguments, sign},
    };
    use crate::test_utils::{self, GenProtocol, MockCryptoRng};
    use frost_secp256k1::VerifyingKey;
    use k256::ProjectivePoint;
    use rand::RngCore as _;
    use rand_core::{CryptoRngCore, SeedableRng};

    fn generate_random_received_snap(rng: &mut impl CryptoRngCore) -> ReceivedMessageSnapshot {
        let from = Participant::from(rng.next_u32());
        let mut message: [u8; 32] = [0u8; 32];
        rng.fill_bytes(&mut message);
        let message = message.to_vec();
        ReceivedMessageSnapshot::new(from, message)
    }

    #[test]
    fn test_read_next_message() {
        let mut psnap = ParticipantSnapshot::default();
        let mut rvec = Vec::new();
        let mut rng = MockCryptoRng::seed_from_u64(123_123);
        for _ in 0..50 {
            let received_snap = generate_random_received_snap(&mut rng);
            rvec.push(received_snap.clone());
            psnap.push_received_message_snapshot(received_snap);
        }
        for r in rvec {
            let (from, message) = psnap.read_next_message().unwrap();
            let read_message = ReceivedMessageSnapshot::new(from, message);
            assert_eq!(r, read_message);
        }
    }

    #[test]
    fn test_refresh_read_all() {
        let mut psnap = ParticipantSnapshot::default();
        let mut rng = MockCryptoRng::seed_from_u64(123_123);
        for _ in 0..50 {
            let received_snap = generate_random_received_snap(&mut rng);
            psnap.push_received_message_snapshot(received_snap);
        }

        let mut rvec = Vec::new();
        for _ in 0..50 {
            let (from, message) = psnap.read_next_message().unwrap();
            let read_message = ReceivedMessageSnapshot::new(from, message);
            rvec.push(read_message);
        }
        psnap.refresh_read_all();
        for r in rvec {
            let (from, message) = psnap.read_next_message().unwrap();
            let read_message = ReceivedMessageSnapshot::new(from, message);
            assert_eq!(r, read_message);
        }
    }

    fn prepare_keys(p: Participant, f: &Polynomial, big_x: ProjectivePoint) -> KeygenOutput {
        let private_share = f.eval_at_participant(p).unwrap();
        let verifying_key = VerifyingKey::new(big_x);
        KeygenOutput {
            private_share: SigningShare::new(private_share.0),
            public_key: verifying_key,
        }
    }

    #[test]
    fn ecdsa_sign_should_return_same_snapshot_when_executed_twice() {
        let max_malicious = 2;
        let num_participants = 5;
        let participants = test_utils::generate_participants(num_participants);

        let mut rng = MockCryptoRng::seed_from_u64(42u64);
        let f = Polynomial::generate_polynomial(None, max_malicious, &mut rng).unwrap();
        let big_x = ProjectivePoint::GENERATOR * f.eval_at_zero().unwrap().0;
        let coordinator = participants[0];
        let tweak = Tweak::new(Scalar::from(3u64));
        let msg_hash = Scalar::from(5u64);

        let mut results = Vec::new();
        let mut snapshots = Vec::new();

        let root_rng_seed = rng.next_u64();
        // Running the protocol twice
        for _ in 0..2 {
            // needed because each iteration must compute the same values
            let mut root_rng = MockCryptoRng::seed_from_u64(root_rng_seed);
            let mut protocols: GenProtocol<SignatureOption> =
                Vec::with_capacity(participants.len());
            for p in &participants {
                let rng_p = MockCryptoRng::seed_from_u64(root_rng.next_u64());
                // simulating the key packages for each participant
                let keygen_out = prepare_keys(*p, &f, big_x);
                let protocol = sign(
                    &participants[..],
                    coordinator,
                    *p,
                    SignArguments {
                        keygen_out,
                        max_malicious: max_malicious.into(),
                    },
                    tweak,
                    msg_hash,
                    rng_p,
                )
                .unwrap();
                protocols.push((*p, Box::new(protocol)));
            }
            let (result, snapshot) =
                test_utils::run_protocol_and_take_snapshots(protocols).unwrap();
            results.push(result);
            snapshots.push(snapshot);
        }

        // Check the results are the same
        let as_scalars = |output: &SignatureOption| output.as_ref().map(|sig| (sig.big_r, sig.s));
        assert!(results[0].iter().all(|(p1, o1)| {
            results[1]
                .iter()
                .any(|(p2, o2)| p1 == p2 && as_scalars(o1) == as_scalars(o2))
        }));

        // Check the messages sent per participants are the same
        for p in participants {
            while let Some((sender1, msg1)) = snapshots[0].read_next_message_for_participant(p) {
                let (sender2, msg2) = snapshots[1].read_next_message_for_participant(p).unwrap();
                assert!(sender1 == sender2 && msg1 == msg2);
            }
        }
    }
}
