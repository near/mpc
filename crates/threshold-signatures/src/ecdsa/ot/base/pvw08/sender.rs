use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::Zeroizing;

use super::{crs::Crs, receiver::ReceiverPublicKey};
use crate::{
    ecdsa::{CoefficientCommitment, Field, ProjectivePoint, Secp256K1ScalarField},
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
                let u = g * &*s + h * &*t;
                let mask = Zeroizing::new(p * &*s + q * &*t);
                let w = &*mask + message;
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

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use rand::SeedableRng;
    use rstest::rstest;

    use super::*;
    use crate::{
        crypto::hash,
        ecdsa::{Scalar, Secp256K1Sha256},
        test_utils::MockCryptoRng,
    };

    fn receiver() -> Participant {
        Participant::from(1u32)
    }

    fn crs() -> Crs {
        let sid = hash::hash(&"session").unwrap().into();
        Crs::derive(&sid, Participant::from(0u32), receiver()).unwrap()
    }

    fn random_point(rng: &mut impl CryptoRngCore) -> ProjectivePoint {
        ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng)
    }

    /// The receiver's side of a batch: its choice bits, exponents and keys.
    struct Receiver {
        choices: Vec<u8>,
        exponents: Vec<Scalar>,
        public_keys: Vec<ReceiverPublicKey>,
    }

    fn receiver_keys(crs: &Crs, batch_size: usize, rng: &mut impl CryptoRngCore) -> Receiver {
        let choices: Vec<u8> = (0..batch_size).map(|i| u8::from(i % 2 == 1)).collect();
        let exponents: Vec<Scalar> = (0..batch_size)
            .map(|_| frost_core::random_nonzero::<Secp256K1Sha256, _>(rng))
            .collect();
        let public_keys = choices
            .iter()
            .zip(&exponents)
            .map(|(&choice, &exponent)| {
                let (g, h) = crs.branch(Choice::from(choice));
                ReceiverPublicKey {
                    p: CoefficientCommitment::new(g * exponent),
                    q: CoefficientCommitment::new(h * exponent),
                }
            })
            .collect();
        Receiver {
            choices,
            exponents,
            public_keys,
        }
    }

    fn random_messages(
        batch_size: usize,
        rng: &mut impl CryptoRngCore,
    ) -> Vec<[ProjectivePoint; 2]> {
        (0..batch_size)
            .map(|_| [random_point(rng), random_point(rng)])
            .collect()
    }

    #[test]
    fn encrypt__should_let_the_receiver_recover_the_chosen_message_only() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let batch_size = 50;
        let receiver_side = receiver_keys(&crs, batch_size, &mut rng);
        let messages = random_messages(batch_size, &mut rng);

        // When
        let ciphertexts = encrypt(
            &crs,
            receiver(),
            &receiver_side.public_keys,
            &messages,
            &mut rng,
        )
        .unwrap();

        // Then
        let recovered: Vec<_> = ciphertexts
            .iter()
            .zip(&receiver_side.exponents)
            .zip(&messages)
            .map(|((ciphertext, r), [m0, m1])| {
                [
                    ciphertext.w0.value() - ciphertext.u0.value() * r == *m0,
                    ciphertext.w1.value() - ciphertext.u1.value() * r == *m1,
                ]
            })
            .collect();
        let expected: Vec<_> = receiver_side
            .choices
            .iter()
            .map(|&choice| [choice == 0, choice == 1])
            .collect();
        assert_eq!(recovered, expected);
    }

    #[test]
    fn encrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let mut public_keys = receiver_keys(&crs, 4, &mut rng).public_keys;
        let messages = random_messages(4, &mut rng);
        public_keys.pop();

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng);

        // Then
        assert_eq!(
            result.err(),
            Some(ProtocolError::UnexpectedLength {
                expected: 4,
                actual: 3,
                participant: receiver(),
            })
        );
    }

    fn identity() -> CoefficientCommitment {
        CoefficientCommitment::new(ProjectivePoint::IDENTITY)
    }

    #[rstest]
    #[case::first_point(|key: &mut ReceiverPublicKey| key.p = identity())]
    #[case::second_point(|key: &mut ReceiverPublicKey| key.q = identity())]
    fn encrypt__should_reject_a_public_key_with_an_identity_point(
        #[case] set_identity: fn(&mut ReceiverPublicKey),
    ) {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let mut public_keys = receiver_keys(&crs, 4, &mut rng).public_keys;
        let messages = random_messages(4, &mut rng);
        set_identity(&mut public_keys[2]);

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng);

        // Then
        assert_eq!(result.err(), Some(ProtocolError::IdentityElement));
    }

    #[test]
    fn encrypt__should_match_snapshot() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let public_keys = receiver_keys(&crs, 2, &mut rng).public_keys;
        let messages = random_messages(2, &mut rng);

        // When
        let ciphertexts = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng).unwrap();

        // Then
        insta::assert_json_snapshot!(ciphertexts);
    }
}
