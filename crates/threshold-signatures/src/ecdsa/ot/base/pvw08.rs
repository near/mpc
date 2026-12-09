//! Batched OT from the DDH dual-mode cryptosystem of
//! \[[PVW08](https://eprint.iacr.org/2007/348)\], in messy mode.
//!
//! The protocol is specified in `docs/ecdsa/pvw08.md`.

mod crs;
mod receiver;
mod sender;

pub use crs::Crs;
pub use receiver::{ReceiverPublicKey, ReceiverSecrets};
pub use sender::{SenderCiphertext, encrypt};

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use rand::SeedableRng;
    use rand_core::CryptoRngCore;
    use rstest::rstest;
    use serde::{Serialize, de::DeserializeOwned};
    use subtle::ConditionallySelectable;

    use super::*;
    use crate::{
        crypto::{constants::SECURITY_PARAMETER, hash},
        ecdsa::{
            CoefficientCommitment, Field, ProjectivePoint, Secp256K1ScalarField,
            ot::bits::BitVector,
        },
        errors::ProtocolError,
        participants::Participant,
        test_utils::MockCryptoRng,
    };

    fn sender() -> Participant {
        Participant::from(0u32)
    }

    fn receiver() -> Participant {
        Participant::from(1u32)
    }

    fn crs() -> Crs {
        let sid = hash::hash(&"session").unwrap().into();
        Crs::derive(&sid, sender(), receiver()).unwrap()
    }

    fn random_secrets(rng: &mut impl CryptoRngCore) -> ReceiverSecrets {
        ReceiverSecrets::new(&BitVector::random(rng), rng)
    }

    fn random_messages(rng: &mut impl CryptoRngCore) -> Vec<[ProjectivePoint; 2]> {
        let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng);
        (0..SECURITY_PARAMETER)
            .map(|_| [point(), point()])
            .collect()
    }

    /// Serializes and deserializes `message`, as sending it to the other party does.
    fn over_the_wire<T: Serialize + DeserializeOwned>(message: &T) -> T {
        let bytes = rmp_serde::to_vec(message).unwrap();
        rmp_serde::from_slice(&bytes).unwrap()
    }

    #[test]
    fn pvw08__should_output_the_chosen_messages() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let choices = BitVector::random(&mut rng);
        let messages = random_messages(&mut rng);

        // When
        let secrets = ReceiverSecrets::new(&choices, &mut rng);
        let public_keys = over_the_wire(&secrets.public_keys(&crs));
        let ciphertexts = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng).unwrap();
        let output = secrets
            .decrypt(sender(), &over_the_wire(&ciphertexts))
            .unwrap();

        // Then
        let expected: Vec<_> = messages
            .iter()
            .zip(choices.bits())
            .map(|([m0, m1], choice)| ProjectivePoint::conditional_select(m0, m1, choice))
            .collect();
        assert_eq!(*output, expected);
    }

    #[test]
    fn pvw08__should_match_snapshot() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let secrets = random_secrets(&mut rng);
        let messages = random_messages(&mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);
        let ciphertexts = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng).unwrap();

        // Then
        // The digest covers both messages of the whole batch.
        let digest = hash::hash(&(public_keys, ciphertexts)).unwrap();
        insta::assert_snapshot!(hex::encode(digest));
    }

    #[test]
    fn encrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let mut public_keys = random_secrets(&mut rng).public_keys(&crs);
        let messages = random_messages(&mut rng);
        public_keys.pop();

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng);

        // Then
        assert_eq!(
            result.err(),
            Some(ProtocolError::UnexpectedLength {
                expected: SECURITY_PARAMETER,
                actual: SECURITY_PARAMETER - 1,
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
        let mut public_keys = random_secrets(&mut rng).public_keys(&crs);
        let messages = random_messages(&mut rng);
        set_identity(&mut public_keys[2]);

        // When
        let result = encrypt(&crs, receiver(), &public_keys, &messages, &mut rng);

        // Then
        assert_eq!(result.err(), Some(ProtocolError::IdentityElement));
    }

    #[test]
    fn decrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = crs();
        let secrets = random_secrets(&mut rng);
        let public_keys = secrets.public_keys(&crs);
        let messages = random_messages(&mut rng);
        let mut ciphertexts =
            encrypt(&crs, receiver(), &public_keys, &messages, &mut rng).unwrap();
        ciphertexts.pop();

        // When
        let result = secrets.decrypt(sender(), &ciphertexts);

        // Then
        assert_eq!(
            result.err(),
            Some(ProtocolError::UnexpectedLength {
                expected: SECURITY_PARAMETER,
                actual: SECURITY_PARAMETER - 1,
                participant: sender(),
            })
        );
    }
}
