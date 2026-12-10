use std::array;

use rand::SeedableRng;
use zeroize::Zeroizing;

use super::base::co15::BatchRandomOTOutputSender;
use super::base::pvw08::{self, ReceiverSecrets, SenderRandomness};
use super::bits::{BitVector, SquareBitMatrix};

use crate::test_utils::MockCryptoRng;

use crate::crypto::{constants::SECURITY_PARAMETER, session_id::SessionId};
use crate::ecdsa::{Field, ProjectivePoint, Secp256K1ScalarField};
use crate::errors::ProtocolError;
use crate::participants::Participant;
use crate::protocol::internal::{self, Comms};
use crate::test_utils;

/// Run the batch random OT protocol between two parties.
pub fn run_batch_random_ot()
-> Result<(BatchRandomOTOutputSender, (BitVector, SquareBitMatrix)), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let s = Participant::from(0u32);
    let r = Participant::from(1u32);
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);

    test_utils::run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s.clone(), {
            let y = super::base::co15::batch_random_ot_sender_helper(&mut rng);
            let chan = comms_s.private_channel(s, r);
            async move { super::base::co15::batch_random_ot_sender(chan, &y).await }
        }),
        &mut internal::make_protocol(comms_r.clone(), {
            let (delta, x) = super::base::co15::batch_random_ot_receiver_random_helper(&mut rng);
            let chan = comms_r.private_channel(r, s);
            async move {
                let k = super::base::co15::batch_random_ot_receiver(chan, &delta, &x).await?;
                Ok((delta, k))
            }
        }),
    )
}

pub type Pvw08Messages = [[ProjectivePoint; 2]; SECURITY_PARAMETER];
pub type Pvw08Output = Zeroizing<Vec<ProjectivePoint>>;

/// Run the PVW08 batch OT protocol between two parties, each with its own
/// session identifier. Returns the sender's messages, then the receiver's
/// choice bits and output.
pub fn run_pvw08_batch_ot(
    sender_sid: SessionId,
    receiver_sid: SessionId,
) -> Result<(Pvw08Messages, (BitVector, Pvw08Output)), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let s = Participant::from(0u32);
    let r = Participant::from(1u32);
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);

    test_utils::run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s.clone(), {
            let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(&mut rng);
            let messages: Pvw08Messages = array::from_fn(|_| [point(), point()]);
            let randomness = SenderRandomness::random(&mut rng);
            let chan = comms_s.private_channel(s, r);
            async move {
                pvw08::batch_ot_sender(chan, &sender_sid, s, &messages, &randomness).await?;
                Ok(messages)
            }
        }),
        &mut internal::make_protocol(comms_r.clone(), {
            let choices = BitVector::random(&mut rng);
            let secrets = ReceiverSecrets::new(&choices, &mut rng);
            let chan = comms_r.private_channel(r, s);
            async move {
                let output = pvw08::batch_ot_receiver(chan, &receiver_sid, r, &secrets).await?;
                Ok((choices, output))
            }
        }),
    )
}
