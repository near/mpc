use std::array;

use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{crs::Crs, receiver::ReceiverPublicKey};
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, Field, ProjectivePoint, Scalar, Secp256K1ScalarField},
    errors::ProtocolError,
    participants::Participant,
};

/// The sender's secret scalars `[s, t]` of step 1.6, for both branches of
/// every transfer. Whoever learns them can unmask the messages.
#[derive(ZeroizeOnDrop)]
pub struct SenderRandomness([[[Scalar; 2]; 2]; SECURITY_PARAMETER]);

impl SenderRandomness {
    /// Samples the scalars of one run. They must not serve a second run.
    pub fn random(rng: &mut impl CryptoRngCore) -> Self {
        let mut pair = || {
            [
                Secp256K1ScalarField::random(rng),
                Secp256K1ScalarField::random(rng),
            ]
        };
        Self(array::from_fn(|_| [pair(), pair()]))
    }
}

/// Round 1 of the sender: encrypts the two messages of every transfer under
/// the receiver's keys.
///
/// `public_keys` is the message received from `receiver`. It is rejected
/// if it does not hold one key per transfer, or holds the identity.
#[expect(non_snake_case)]
pub fn encrypt(
    crs: &Crs,
    receiver: Participant,
    public_keys: &[ReceiverPublicKey],
    messages: &[[ProjectivePoint; 2]; SECURITY_PARAMETER],
    randomness: &SenderRandomness,
) -> Result<Vec<SenderCiphertext>, ProtocolError> {
    if public_keys.len() != SECURITY_PARAMETER {
        return Err(ProtocolError::UnexpectedLength {
            expected: SECURITY_PARAMETER,
            actual: public_keys.len(),
            participant: receiver,
        });
    }

    let identity = ProjectivePoint::IDENTITY;
    public_keys
        .iter()
        .zip(messages)
        .zip(&randomness.0)
        .map(|((public_key, [M0, M1]), [st0, st1])| {
            let (P, Q) = (public_key.P.value(), public_key.Q.value());
            // Step 1.5
            // The identity pair would send both messages in the clear.
            if P == identity || Q == identity {
                return Err(ProtocolError::IdentityElement);
            }

            let encrypt = |b: u8, M_b: &ProjectivePoint, [s, t]: &[Scalar; 2]| {
                let (G, H) = crs.branch(Choice::from(b));
                // Step 1.6
                let U = G * s + H * t;
                let V = Zeroizing::new(P * s + Q * t);
                let V: &ProjectivePoint = &V;
                // Step 1.7
                let W = V + M_b;
                (CoefficientCommitment::new(U), CoefficientCommitment::new(W))
            };
            let (U0, W0) = encrypt(0, M0, st0);
            let (U1, W1) = encrypt(1, M1, st1);
            Ok(SenderCiphertext { U0, W0, U1, W1 })
        })
        .collect()
}

/// The sender's message `(U_0, W_0, U_1, W_1)` for one transfer.
/// Deserialization rejects the identity.
#[derive(Serialize, Deserialize)]
#[expect(non_snake_case)]
pub struct SenderCiphertext {
    pub(super) U0: CoefficientCommitment,
    pub(super) W0: CoefficientCommitment,
    pub(super) U1: CoefficientCommitment,
    pub(super) W1: CoefficientCommitment,
}
