use rand::SeedableRng;

use super::base::co15::BatchRandomOTOutputSender;
use super::base::pvw08::{ChosenMessages, Crs};
use super::bits::{BitVector, SquareBitMatrix};

use crate::test_utils::MockCryptoRng;
use crate::test_utils::ot::{self as ot_utils, Pvw08Messages};

use crate::crypto::session_id::SessionId;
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

/// Run the PVW08 batch OT protocol between two parties, each with the string
/// of its own session identifier. Returns the sender's messages, the
/// receiver's choice bits and the receiver's output.
pub fn run_pvw08_batch_ot(
    sender_sid: SessionId,
    receiver_sid: SessionId,
) -> Result<(Pvw08Messages, BitVector, ChosenMessages), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let s = Participant::from(0u32);
    let r = Participant::from(1u32);
    let messages = ot_utils::random_pvw08_messages(&mut rng);
    let choices = BitVector::random(&mut rng);
    let output = ot_utils::run_pvw08_batch_ot(
        Crs::derive(&sender_sid, s, r)?,
        Crs::derive(&receiver_sid, s, r)?,
        messages,
        choices,
    )?;
    Ok((messages, choices, output))
}
