use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::Zeroizing;

use super::{crs::Crs, receiver::ReceiverPublicKey};
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, Field, ProjectivePoint, Scalar, Secp256K1ScalarField},
    errors::ProtocolError,
};

/// The points `[U, V]` of both branches of one transfer.
type Masks = [[ProjectivePoint; 2]; 2];

/// Rejects the receiver's message if a public key holds the identity.
#[expect(non_snake_case)]
pub fn reject_identity(
    public_keys: &[ReceiverPublicKey; SECURITY_PARAMETER],
) -> Result<(), ProtocolError> {
    let identity = ProjectivePoint::IDENTITY;
    // The identity pair would send both messages in the clear.
    let holds_identity = public_keys.iter().any(|public_key| {
        let (P, Q) = (public_key.P.value(), public_key.Q.value());
        P == identity || Q == identity
    });
    if holds_identity {
        return Err(ProtocolError::IdentityElement);
    }
    Ok(())
}

/// Samples the points `[U, V]` of both branches of every transfer, under the
/// receiver's keys. Each `V` masks a message.
#[expect(non_snake_case)]
pub fn randomize(
    crs: &Crs,
    public_keys: &[ReceiverPublicKey; SECURITY_PARAMETER],
    rng: &mut impl CryptoRngCore,
) -> Zeroizing<Vec<Masks>> {
    // A growing buffer would leave unwiped copies of the masks.
    let mut masks = Zeroizing::new(Vec::with_capacity(SECURITY_PARAMETER));
    for public_key in public_keys {
        let (P, Q) = (public_key.P.value(), public_key.Q.value());
        let mut branch = |b: u8| {
            let (G, H) = crs.branch(Choice::from(b));
            // Whoever learns `s` and `t` can unmask the message.
            let s = Zeroizing::new(Secp256K1ScalarField::random(rng));
            let t = Zeroizing::new(Secp256K1ScalarField::random(rng));
            // References avoid unwiped copies of the secrets.
            let (s, t): (&Scalar, &Scalar) = (&s, &t);
            [G * s + H * t, P * s + Q * t]
        };
        masks.push([branch(0), branch(1)]);
    }
    masks
}

/// Masks the two messages of every transfer into the sender's message.
#[expect(non_snake_case)]
pub fn mask_messages(
    masks: &[Masks],
    messages: &[[ProjectivePoint; 2]; SECURITY_PARAMETER],
) -> Vec<SenderCiphertext> {
    masks
        .iter()
        .zip(messages)
        .map(|([[U0, V0], [U1, V1]], [M0, M1])| SenderCiphertext {
            U0: CoefficientCommitment::new(*U0),
            W0: CoefficientCommitment::new(V0 + M0),
            U1: CoefficientCommitment::new(*U1),
            W1: CoefficientCommitment::new(V1 + M1),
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
