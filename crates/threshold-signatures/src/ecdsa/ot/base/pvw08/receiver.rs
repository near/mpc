use std::array;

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

/// The receiver's choice bits `b` and secret scalars `r`, one of each for
/// every transfer of the batch.
#[derive(ZeroizeOnDrop)]
pub struct ReceiverSecrets {
    b: BitVector,
    r: ScalarVector,
}

impl ReceiverSecrets {
    /// Takes one choice bit per transfer and samples a scalar for each.
    pub fn new(choices: &BitVector, rng: &mut impl CryptoRngCore) -> Self {
        // Step 1.1
        let r = ScalarVector::random_nonzero(rng);
        Self { b: *choices, r }
    }

    /// Round 1 of the receiver: computes the public key of every transfer.
    #[expect(non_snake_case)]
    pub fn public_keys(&self, crs: &Crs) -> Vec<ReceiverPublicKey> {
        // Step 1.2
        self.r
            .iter()
            .zip(self.b.bits())
            .map(|(r_i, b_i)| {
                let (G, H) = crs.branch(b_i);
                ReceiverPublicKey {
                    P: CoefficientCommitment::new(G * r_i),
                    Q: CoefficientCommitment::new(H * r_i),
                }
            })
            .collect()
    }

    /// Round 2 of the receiver: recovers the chosen message of every transfer.
    ///
    /// `ciphertexts` is the message received from `sender`. It is rejected
    /// if it does not hold one ciphertext per transfer.
    #[expect(non_snake_case)]
    pub fn decrypt(
        &self,
        sender: Participant,
        ciphertexts: &[SenderCiphertext],
    ) -> Result<Zeroizing<Vec<ProjectivePoint>>, ProtocolError> {
        if ciphertexts.len() != SECURITY_PARAMETER {
            return Err(ProtocolError::UnexpectedLength {
                expected: SECURITY_PARAMETER,
                actual: ciphertexts.len(),
                participant: sender,
            });
        }

        // A growing buffer would leave unwiped copies of the messages.
        let mut M = Zeroizing::new(Vec::with_capacity(SECURITY_PARAMETER));
        let transfers = self.r.iter().zip(self.b.bits()).zip(ciphertexts);
        // Step 2.3
        M.extend(transfers.map(|((r_i, b_i), ciphertext)| {
            let select = |c0: &CoefficientCommitment, c1: &CoefficientCommitment| {
                ProjectivePoint::conditional_select(&c0.value(), &c1.value(), b_i)
            };
            let U = select(&ciphertext.U0, &ciphertext.U1);
            let W = select(&ciphertext.W0, &ciphertext.W1);
            // `V` alone unmasks the chosen message.
            let V = Zeroizing::new(U * r_i);
            let V: &ProjectivePoint = &V;
            W - V
        }));
        Ok(M)
    }
}

// The batch has one transfer per choice bit.
const _: () = assert!(BitVector::BITS == SECURITY_PARAMETER);

/// A vector of secret scalars, one per bit of a [`BitVector`].
#[derive(ZeroizeOnDrop)]
struct ScalarVector([Scalar; BitVector::BITS]);

impl ScalarVector {
    fn random_nonzero(rng: &mut impl CryptoRngCore) -> Self {
        Self(array::from_fn(|_| {
            frost_core::random_nonzero::<Secp256K1Sha256, _>(rng)
        }))
    }

    fn iter(&self) -> impl Iterator<Item = &Scalar> {
        self.0.iter()
    }
}

/// The receiver's message `(P, Q)` for one transfer. Deserialization rejects
/// the identity.
#[derive(Serialize, Deserialize)]
#[expect(non_snake_case)]
pub struct ReceiverPublicKey {
    pub(super) P: CoefficientCommitment,
    pub(super) Q: CoefficientCommitment,
}
