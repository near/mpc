use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::Zeroizing;

use super::{crs::Crs, receiver::ReceiverPublicKey};
use crate::{
    ecdsa::{CoefficientCommitment, Field, ProjectivePoint, Scalar, Secp256K1ScalarField},
    errors::ProtocolError,
    participants::Participant,
};

/// Encrypts the two messages of every transfer under the receiver's keys.
///
/// `public_keys` is the message received from `receiver`. It is rejected
/// if it does not hold one key per transfer, or holds the identity.
pub fn encrypt(
    crs: &Crs,
    receiver: Participant,
    public_keys: &[ReceiverPublicKey],
    messages: &[[ProjectivePoint; 2]],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<SenderCiphertext>, ProtocolError> {
    if public_keys.len() != messages.len() {
        return Err(ProtocolError::UnexpectedLength {
            expected: messages.len(),
            actual: public_keys.len(),
            participant: receiver,
        });
    }

    let identity = ProjectivePoint::IDENTITY;
    public_keys
        .iter()
        .zip(messages)
        .map(|(public_key, [m0, m1])| {
            let (p, q) = (public_key.p.value(), public_key.q.value());
            // Step 1.5 of the spec rejects a key with any identity point.
            // The identity pair would send both messages in the clear.
            if p == identity || q == identity {
                return Err(ProtocolError::IdentityElement);
            }

            let mut encrypt = |branch: u8, message: &ProjectivePoint| {
                let (g, h) = crs.branch(Choice::from(branch));
                // Whoever learns `s` and `t` can unmask the message.
                let s = Zeroizing::new(Secp256K1ScalarField::random(rng));
                let t = Zeroizing::new(Secp256K1ScalarField::random(rng));
                // References avoid unwiped copies of the secrets.
                let (s, t): (&Scalar, &Scalar) = (&s, &t);
                let u = g * s + h * t;
                let mask = Zeroizing::new(p * s + q * t);
                let mask: &ProjectivePoint = &mask;
                let w = mask + message;
                (CoefficientCommitment::new(u), CoefficientCommitment::new(w))
            };
            let (u0, w0) = encrypt(0, m0);
            let (u1, w1) = encrypt(1, m1);
            Ok(SenderCiphertext { u0, w0, u1, w1 })
        })
        .collect()
}

/// The sender's message for one transfer. Deserialization rejects the
/// identity.
#[derive(Serialize, Deserialize)]
pub struct SenderCiphertext {
    pub(super) u0: CoefficientCommitment,
    pub(super) w0: CoefficientCommitment,
    pub(super) u1: CoefficientCommitment,
    pub(super) w1: CoefficientCommitment,
}
