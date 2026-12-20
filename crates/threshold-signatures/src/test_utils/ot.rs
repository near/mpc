//! Runners and inputs of the base OT protocols, for the benchmarks.

use std::array;

use rand::SeedableRng;
use rand_core::CryptoRng;

pub use crate::ecdsa::ot::bits::BitVector;

use crate::crypto::{constants::SECURITY_PARAMETER, hash, session_id::SessionId};
use crate::ecdsa::ot::base::co15::{self, BatchRandomOTOutputSender};
use crate::ecdsa::ot::base::pvw08::{self, ChosenMessages, Crs};
use crate::ecdsa::ot::bits::SquareBitMatrix;
use crate::ecdsa::{Field, ProjectivePoint, Secp256K1ScalarField};
use crate::errors::ProtocolError;
use crate::participants::Participant;
use crate::protocol::internal::{self, Comms};
use crate::test_utils::{MockCryptoRng, run_two_party_protocol};

pub type Pvw08Messages = [[ProjectivePoint; 2]; SECURITY_PARAMETER];

pub fn pvw08_session_id(label: &str) -> Result<SessionId, ProtocolError> {
    hash::hash(&label).map(SessionId::from)
}

/// Samples the sender's two messages of every transfer.
pub fn random_pvw08_messages(rng: &mut impl CryptoRng) -> Pvw08Messages {
    let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng);
    array::from_fn(|_| [point(), point()])
}

/// Runs the PVW08 batch OT between two parties, each with its own string.
/// Returns the receiver's output.
pub fn run_pvw08_batch_ot(
    sender_crs: Crs,
    receiver_crs: Crs,
    messages: Pvw08Messages,
    choices: BitVector,
) -> Result<ChosenMessages, ProtocolError> {
    let (s, r) = parties();
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);
    let mut rng_s = MockCryptoRng::seed_from_u64(0);
    let mut rng_r = MockCryptoRng::seed_from_u64(1);

    let chan_s = comms_s.private_channel(s, r);
    let chan_r = comms_r.private_channel(r, s);
    let sender =
        async move { pvw08::batch_ot_sender(chan_s, &sender_crs, &messages, &mut rng_s).await };
    let receiver =
        async move { pvw08::batch_ot_receiver(chan_r, &receiver_crs, &choices, &mut rng_r).await };

    let ((), output) = run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s, sender),
        &mut internal::make_protocol(comms_r, receiver),
    )?;
    Ok(output)
}

/// Runs the CO15 batch random OT between two parties.
pub fn run_co15_batch_random_ot()
-> Result<(BatchRandomOTOutputSender, (BitVector, SquareBitMatrix)), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let (s, r) = parties();
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);

    let y = co15::batch_random_ot_sender_helper(&mut rng);
    let (delta, x) = co15::batch_random_ot_receiver_random_helper(&mut rng);
    let chan_s = comms_s.private_channel(s, r);
    let chan_r = comms_r.private_channel(r, s);
    let sender = async move { co15::batch_random_ot_sender(chan_s, &y).await };
    let receiver = async move {
        let k = co15::batch_random_ot_receiver(chan_r, &delta, &x).await?;
        Ok((delta, k))
    };

    run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s, sender),
        &mut internal::make_protocol(comms_r, receiver),
    )
}

fn parties() -> (Participant, Participant) {
    (Participant::from(0u32), Participant::from(1u32))
}
