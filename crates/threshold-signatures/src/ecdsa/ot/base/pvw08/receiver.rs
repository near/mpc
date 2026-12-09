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
                w - &*mask
            })
            .collect();
        Ok(Zeroizing::new(messages))
    }
}

/// The receiver's message for one transfer. Deserialization rejects the
/// identity.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct ReceiverPublicKey {
    pub(super) p: CoefficientCommitment,
    pub(super) q: CoefficientCommitment,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use rand::SeedableRng;

    use super::*;
    use crate::{
        crypto::hash,
        ecdsa::{Field, Secp256K1ScalarField, ot::base::pvw08::encrypt},
        test_utils::MockCryptoRng,
    };

    fn sender() -> Participant {
        Participant::from(0u32)
    }

    fn receiver() -> Participant {
        Participant::from(1u32)
    }

    fn hashed_crs() -> Crs {
        let sid = hash::hash(&"session").unwrap().into();
        Crs::derive(&sid, sender(), receiver()).unwrap()
    }

    fn random_secrets(rng: &mut impl CryptoRngCore) -> ReceiverSecrets {
        ReceiverSecrets::new(&BitVector::random(rng), rng)
    }

    /// Encrypts two random messages per transfer under the keys of `secrets`.
    fn encrypt_random_messages(
        crs: &Crs,
        secrets: &ReceiverSecrets,
        rng: &mut impl CryptoRngCore,
    ) -> (Vec<[ProjectivePoint; 2]>, Vec<SenderCiphertext>) {
        let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng);
        let messages: Vec<_> = (0..SECURITY_PARAMETER)
            .map(|_| [point(), point()])
            .collect();
        let public_keys = secrets.public_keys(crs);
        let ciphertexts = encrypt(crs, receiver(), &public_keys, &messages, rng).unwrap();
        (messages, ciphertexts)
    }

    #[test]
    fn new__should_keep_the_choices_and_sample_one_exponent_per_transfer() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let choices = BitVector::random(&mut rng);

        // When
        let secrets = ReceiverSecrets::new(&choices, &mut rng);

        // Then
        assert_eq!(secrets.choices, choices);
        assert_eq!(secrets.exponents.len(), SECURITY_PARAMETER);
    }

    #[test]
    fn public_keys__should_be_decryptable_on_the_chosen_branch_only() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let (crs, trapdoor) = Crs::messy_with_trapdoor(&mut rng);
        let secrets = random_secrets(&mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);

        // Then
        let decryptable: Vec<_> = public_keys
            .iter()
            .map(|key| trapdoor.decryptable_branches(&key.p.value(), &key.q.value()))
            .collect();
        let expected: Vec<_> = secrets
            .choices
            .bits()
            .map(|choice| {
                let chosen = bool::from(choice);
                [!chosen, chosen]
            })
            .collect();
        assert_eq!(decryptable, expected);
    }

    #[test]
    fn public_keys__should_survive_a_serialization_round_trip() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let public_keys = random_secrets(&mut rng).public_keys(&crs);

        // When
        let bytes = rmp_serde::to_vec(&public_keys).unwrap();
        let decoded: Vec<ReceiverPublicKey> = rmp_serde::from_slice(&bytes).unwrap();

        // Then
        assert_eq!(decoded, public_keys);
    }

    #[test]
    fn public_keys__should_match_snapshot() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let secrets = random_secrets(&mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);

        // Then
        let first_keys: Vec<_> = public_keys.iter().take(2).collect();
        insta::assert_json_snapshot!(first_keys);
    }

    #[test]
    fn decrypt__should_recover_the_chosen_messages() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let secrets = random_secrets(&mut rng);
        let (messages, ciphertexts) = encrypt_random_messages(&crs, &secrets, &mut rng);

        // When
        let decrypted = secrets.decrypt(sender(), &ciphertexts).unwrap();

        // Then
        let expected: Vec<_> = messages
            .iter()
            .zip(secrets.choices.bits())
            .map(|([m0, m1], choice)| ProjectivePoint::conditional_select(m0, m1, choice))
            .collect();
        assert_eq!(*decrypted, expected);
    }

    #[test]
    fn decrypt__should_reject_a_batch_of_the_wrong_length() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let secrets = random_secrets(&mut rng);
        let (_, mut ciphertexts) = encrypt_random_messages(&crs, &secrets, &mut rng);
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

    /// Shows why the string must be messy. In decryption mode, a receiver
    /// holding the trapdoor also recovers the messages it did not choose.
    #[test]
    fn decrypt__should_recover_both_messages_under_a_decryption_mode_string() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let (crs, trapdoor) = Crs::decryption_mode_with_trapdoor(&mut rng);
        let secrets = random_secrets(&mut rng);
        let (messages, ciphertexts) = encrypt_random_messages(&crs, &secrets, &mut rng);
        let other_branch = ReceiverSecrets {
            choices: secrets.choices.not(),
            exponents: secrets
                .choices
                .bits()
                .zip(&secrets.exponents)
                .map(|(choice, exponent)| trapdoor.exponent_on_other_branch(choice, exponent))
                .collect(),
        };

        // When
        let chosen = secrets.decrypt(sender(), &ciphertexts).unwrap();
        let unchosen = other_branch.decrypt(sender(), &ciphertexts).unwrap();

        // Then
        let select = |choices: &BitVector| -> Vec<_> {
            messages
                .iter()
                .zip(choices.bits())
                .map(|([m0, m1], choice)| ProjectivePoint::conditional_select(m0, m1, choice))
                .collect()
        };
        assert_eq!(*chosen, select(&secrets.choices));
        assert_eq!(*unchosen, select(&other_branch.choices));
    }
}
