use k256::Scalar;
use rand::SeedableRng;

use super::base::co15::BatchRandomOTOutputSender;
use super::bits::{BitVector, SquareBitMatrix};

use crate::crypto::constants::SECURITY_PARAMETER;
use crate::test_utils::MockCryptoRng;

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
            let mut delta = BitVector::zero();
            let mut x = [Scalar::ZERO; SECURITY_PARAMETER];
            super::base::co15::batch_random_ot_receiver_random_helper(&mut rng, &mut delta, &mut x);
            let chan = comms_r.private_channel(r, s);
            async move {
                let k = super::base::co15::batch_random_ot_receiver(chan, &delta, &x).await?;
                Ok((delta, k))
            }
        }),
    )
}
