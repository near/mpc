use frost_core::{Field, Group, serialization::SerializableScalar};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use std::slice::Iter;
use subtle::ConditionallySelectable;

use crate::{
    crypto::proofs::strobe_transcript::TranscriptRng, errors::ProtocolError,
    protocol::internal::PrivateChannel,
};

use crate::ecdsa::ot::extension::kos15_roy22::random::RandomOTExtensionReceiverOut;
use crate::ecdsa::{Scalar, Secp256K1Sha256};

type Secp256 = Secp256K1Sha256;

#[derive(Serialize, Deserialize)]
struct MTAScalars(Vec<(SerializableScalar<Secp256>, SerializableScalar<Secp256>)>);

impl MTAScalars {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn iter(&self) -> Iter<'_, (SerializableScalar<Secp256>, SerializableScalar<Secp256>)> {
        self.0.iter()
    }
}

/// Generates the random values needed in `mta_sender`
pub(super) fn mta_sender_random_helper(size: usize, rng: &mut impl CryptoRng) -> Vec<Scalar> {
    (0..size)
        .map(|_| <<Secp256 as frost_core::Ciphersuite>::Group as Group>::Field::random(rng))
        .collect()
}

/// The sender for multiplicative to additive conversion.
pub async fn mta_sender(
    mut chan: PrivateChannel,
    v: &[(Scalar, Scalar)],
    a: Scalar,
    delta: &[Scalar],
) -> Result<Scalar, ProtocolError> {
    // Step 1
    // `delta` is computed in `mta_sender_random_helper`

    // Step 2
    let c: MTAScalars = MTAScalars(
        delta
            .iter()
            .zip(v.iter())
            .map(|(delta_i, (v0_i, v1_i))| {
                (
                    SerializableScalar(*v0_i + delta_i + a),
                    SerializableScalar(*v1_i + delta_i - a),
                )
            })
            .collect(),
    );
    let wait0 = chan.next_waitpoint();
    chan.send(wait0, &c)?;

    // Step 7
    let wait1 = chan.next_waitpoint();
    let (chi1, seed): (SerializableScalar<Secp256>, [u8; 32]) = chan.recv(wait1).await?;

    let (first_delta, rest_delta) = delta
        .split_first()
        .ok_or_else(|| ProtocolError::AssertionFailed("delta must be non-empty".to_string()))?;
    let mut alpha = *first_delta * chi1.0;

    let mut prng = TranscriptRng::new(&seed);
    for delta_i in rest_delta {
        let chi_i =
            <<Secp256 as frost_core::Ciphersuite>::Group as Group>::Field::random(&mut prng);
        alpha += *delta_i * chi_i;
    }

    Ok(-alpha)
}

/// Generates the random values needed in `mta_receiver`
pub(super) fn mta_receiver_random_helper(rng: &mut impl CryptoRng, seed: &mut [u8; 32]) {
    rng.fill_bytes(seed);
}

/// The receiver for multiplicative to additive conversion.
pub async fn mta_receiver(
    mut chan: PrivateChannel,
    tv: RandomOTExtensionReceiverOut,
    b: Scalar,
    seed: &[u8; 32],
) -> Result<Scalar, ProtocolError> {
    let size = tv.len();

    // Step 3
    let wait0 = chan.next_waitpoint();
    let c: MTAScalars = chan.recv(wait0).await?;
    if tv.is_empty() {
        return Err(ProtocolError::AssertionFailed(
            "tv must be non-empty".to_owned(),
        ));
    }
    if c.len() != tv.len() {
        return Err(ProtocolError::AssertionFailed(
            "length of c was incorrect".to_owned(),
        ));
    }
    let mut m = tv
        .iter()
        .zip(c.iter())
        .map(|((t_i, v_i), (c0_i, c1_i))| Scalar::conditional_select(&c0_i.0, &c1_i.0, t_i) - v_i);

    // Step 4
    // `seed` generated in `mta_receiver_random_helper`
    let mut prng = TranscriptRng::new(seed);
    let chi: Vec<Scalar> = (1..size)
        .map(|_| <<Secp256 as frost_core::Ciphersuite>::Group as Group>::Field::random(&mut prng))
        .collect();

    let mut chi1 = Scalar::ZERO;
    for ((t_i, _), &chi_i) in tv.iter().skip(1).zip(chi.iter()) {
        chi1 += Scalar::conditional_select(&chi_i, &(-chi_i), t_i);
    }
    chi1 = b - chi1;
    // tv is validated non-empty above
    let tv0_choice = tv.iter().next().expect("tv validated non-empty above").0;
    chi1.conditional_assign(&(-chi1), tv0_choice);

    // Step 5
    let mut beta = chi1
        * m.next().ok_or_else(|| {
            ProtocolError::AssertionFailed("Not enough elements received".to_string())
        })?;
    for (&chi_i, m_i) in chi.iter().zip(m) {
        beta += chi_i * m_i;
    }

    // Step 6
    let wait1 = chan.next_waitpoint();
    let chi1 = SerializableScalar::<Secp256>(chi1);
    chan.send(wait1, &(chi1, seed))?;

    Ok(beta)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::crypto::constants::{BITS, SECURITY_PARAMETER};
    use k256::Scalar;
    use rand::SeedableRng;
    use rand_core::Rng;
    use subtle::Choice;

    use crate::errors::ProtocolError;
    use crate::participants::Participant;
    use crate::protocol::internal::{self, Comms};
    use crate::test_utils::{self, MockCryptoRng};

    /// Run the multiplicative to additive protocol
    fn run_mta(
        (v, a): (Vec<(Scalar, Scalar)>, Scalar),
        (tv, b): (RandomOTExtensionReceiverOut, Scalar),
    ) -> Result<(Scalar, Scalar), ProtocolError> {
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let s = Participant::from(0u32);
        let r = Participant::from(1u32);
        let ctx_s = Comms::with_buffer_capacity(usize::MAX);
        let ctx_r = Comms::with_buffer_capacity(usize::MAX);

        test_utils::run_two_party_protocol(
            s,
            r,
            &mut internal::make_protocol(ctx_s.clone(), {
                let delta = mta_sender_random_helper(v.len(), &mut rng);
                let chan = ctx_s.private_channel(s, r);
                async move { mta_sender(chan, &v, a, &delta).await }
            }),
            &mut internal::make_protocol(ctx_r.clone(), {
                let mut seed = [0u8; 32];
                mta_receiver_random_helper(&mut rng, &mut seed);
                let chan = ctx_r.private_channel(r, s);
                async move { mta_receiver(chan, tv, b, &seed).await }
            }),
        )
    }

    #[test]
    fn test_mta() {
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let batch_size = BITS + SECURITY_PARAMETER;

        let v: Vec<_> = (0..batch_size)
            .map(|_| {
                (
                    Scalar::generate_biased_from_rng(&mut rng),
                    Scalar::generate_biased_from_rng(&mut rng),
                )
            })
            .collect();
        let tv: RandomOTExtensionReceiverOut = v
            .iter()
            .map(|(v0, v1)| {
                let c = Choice::from((rng.next_u64() & 1) as u8);
                (c, Scalar::conditional_select(v0, v1, c))
            })
            .collect();

        let a = Scalar::generate_biased_from_rng(&mut rng);
        let b = Scalar::generate_biased_from_rng(&mut rng);
        let (alpha, beta) = run_mta((v, a), (tv, b)).unwrap();

        assert_eq!(a * b, alpha + beta);
    }
}
