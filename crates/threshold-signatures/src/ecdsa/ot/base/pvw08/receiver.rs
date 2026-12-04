use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::ZeroizeOnDrop;

use super::crs::Crs;
use crate::ecdsa::{CoefficientCommitment, Scalar, Secp256K1Sha256};

/// The receiver's choice bits and secret exponents for a batch of transfers.
#[derive(ZeroizeOnDrop)]
pub struct ReceiverSecrets {
    /// One bit per transfer, each 0 or 1.
    choices: Vec<u8>,
    exponents: Vec<Scalar>,
}

impl ReceiverSecrets {
    /// Takes one choice bit per transfer and samples an exponent for each.
    pub fn new(choices: impl IntoIterator<Item = Choice>, rng: &mut impl CryptoRngCore) -> Self {
        let choices: Vec<u8> = choices
            .into_iter()
            .map(|choice| choice.unwrap_u8())
            .collect();
        // A zero exponent would yield the identity, which the sender rejects.
        let exponents = choices
            .iter()
            .map(|_| frost_core::random_nonzero::<Secp256K1Sha256, _>(rng))
            .collect();
        Self { choices, exponents }
    }

    /// Computes the public key of every transfer: the pair of the chosen
    /// branch of `crs`, raised to the transfer's exponent.
    pub fn public_keys(&self, crs: &Crs) -> Vec<ReceiverPublicKey> {
        self.choices
            .iter()
            .zip(&self.exponents)
            .map(|(&choice, &exponent)| {
                let (g, h) = crs.branch(Choice::from(choice));
                ReceiverPublicKey {
                    p: CoefficientCommitment::new(g * exponent),
                    q: CoefficientCommitment::new(h * exponent),
                }
            })
            .collect()
    }
}

/// The receiver's message for one transfer. Deserialization rejects the
/// identity.
#[derive(Serialize, Deserialize)]
pub struct ReceiverPublicKey {
    pub(super) p: CoefficientCommitment,
    pub(super) q: CoefficientCommitment,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use rand::SeedableRng;

    use super::*;
    use crate::{crypto::hash, participants::Participant, test_utils::MockCryptoRng};

    fn hashed_crs() -> Crs {
        let sid = hash::hash(&"session").unwrap().into();
        Crs::derive(&sid, Participant::from(0u32), Participant::from(1u32)).unwrap()
    }

    fn random_secrets(batch_size: usize, rng: &mut impl CryptoRngCore) -> ReceiverSecrets {
        let mut bits = vec![0u8; batch_size];
        rng.fill_bytes(&mut bits);
        let choices = bits.iter().map(|bit| Choice::from(bit & 1));
        ReceiverSecrets::new(choices, rng)
    }

    #[test]
    fn new__should_keep_the_choices_and_sample_one_exponent_per_transfer() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let choices = [0u8, 1, 1, 0];

        // When
        let secrets = ReceiverSecrets::new(choices.map(Choice::from), &mut rng);

        // Then
        assert_eq!(secrets.choices, choices);
        assert_eq!(secrets.exponents.len(), choices.len());
    }

    #[test]
    fn public_keys__should_be_decryptable_on_the_chosen_branch_only() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let (crs, trapdoor) = Crs::messy_with_trapdoor(&mut rng);
        let secrets = random_secrets(100, &mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);

        // Then
        assert_eq!(public_keys.len(), secrets.choices.len());
        for (public_key, &choice) in public_keys.iter().zip(&secrets.choices) {
            let decryptable =
                trapdoor.decryptable_branches(&public_key.p.value(), &public_key.q.value());
            assert_eq!(decryptable, [choice == 0, choice == 1]);
        }
    }

    #[test]
    fn public_keys__should_survive_a_serialization_round_trip() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let public_keys = random_secrets(10, &mut rng).public_keys(&crs);

        // When
        let bytes = rmp_serde::to_vec(&public_keys).unwrap();
        let decoded: Vec<ReceiverPublicKey> = rmp_serde::from_slice(&bytes).unwrap();

        // Then
        for (decoded, original) in decoded.iter().zip(&public_keys) {
            assert_eq!(decoded.p, original.p);
            assert_eq!(decoded.q, original.q);
        }
    }

    #[test]
    fn public_keys__should_match_snapshot() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let crs = hashed_crs();
        let secrets = random_secrets(2, &mut rng);

        // When
        let public_keys = secrets.public_keys(&crs);

        // Then
        insta::assert_json_snapshot!(public_keys);
    }
}
