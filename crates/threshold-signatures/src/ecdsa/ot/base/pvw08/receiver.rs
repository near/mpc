use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::ConditionallySelectable;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{crs::Crs, sender::SenderCiphertext};
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, ProjectivePoint, Scalar, Secp256K1Sha256, ot::bits::BitVector},
    errors::ProtocolError,
    participants::Participant,
};

/// The receiver's choice bits and secret exponents for a batch of
/// `SECURITY_PARAMETER` transfers.
#[derive(ZeroizeOnDrop)]
pub struct ReceiverSecrets {
    choices: BitVector,
    exponents: Vec<Scalar>,
}

impl ReceiverSecrets {
    /// Takes one choice bit per transfer and samples an exponent for each.
    pub fn new(choices: &BitVector, rng: &mut impl CryptoRngCore) -> Self {
        // A zero exponent would yield the identity, which the sender rejects.
        let exponents = (0..SECURITY_PARAMETER)
            .map(|_| frost_core::random_nonzero::<Secp256K1Sha256, _>(rng))
            .collect();
        Self {
            choices: *choices,
            exponents,
        }
    }

    /// Computes the public key of every transfer: the pair of the chosen
    /// branch of `crs`, raised to the transfer's exponent.
    pub fn public_keys(&self, crs: &Crs) -> Vec<ReceiverPublicKey> {
        self.choices
            .bits()
            .zip(&self.exponents)
            .map(|(choice, exponent)| {
                let (g, h) = crs.branch(choice);
                ReceiverPublicKey {
                    p: CoefficientCommitment::new(g * exponent),
                    q: CoefficientCommitment::new(h * exponent),
                }
            })
            .collect()
    }

    /// Recovers the chosen message of every transfer.
    ///
    /// `ciphertexts` is the message received from `sender`. It is rejected
    /// if it does not hold one ciphertext per transfer.
    pub fn decrypt(
        &self,
        sender: Participant,
        ciphertexts: &[SenderCiphertext],
    ) -> Result<Zeroizing<Vec<ProjectivePoint>>, ProtocolError> {
        if ciphertexts.len() != self.exponents.len() {
            return Err(ProtocolError::UnexpectedLength {
                expected: self.exponents.len(),
                actual: ciphertexts.len(),
                participant: sender,
            });
        }

        let transfers = self.choices.bits().zip(&self.exponents);
        let messages = transfers
            .zip(ciphertexts)
            .map(|((choice, exponent), ciphertext)| {
                let select = |a: &CoefficientCommitment, b: &CoefficientCommitment| {
                    ProjectivePoint::conditional_select(&a.value(), &b.value(), choice)
                };
                let u = select(&ciphertext.u0, &ciphertext.u1);
                let w = select(&ciphertext.w0, &ciphertext.w1);
                // The mask alone unmasks the chosen message.
                let mask = Zeroizing::new(u * exponent);
                let mask: &ProjectivePoint = &mask;
                w - mask
            })
            .collect();
        Ok(Zeroizing::new(messages))
    }
}

/// The receiver's message for one transfer. Deserialization rejects the
/// identity.
#[derive(Serialize, Deserialize)]
pub struct ReceiverPublicKey {
    pub(super) p: CoefficientCommitment,
    pub(super) q: CoefficientCommitment,
}
