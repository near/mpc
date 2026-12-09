use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use super::crs::Crs;
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, Scalar, Secp256K1Sha256, ot::bits::BitVector},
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
    use crate::{crypto::hash, participants::Participant, test_utils::MockCryptoRng};

    fn hashed_crs() -> Crs {
        let sid = hash::hash(&"session").unwrap().into();
        Crs::derive(&sid, Participant::from(0u32), Participant::from(1u32)).unwrap()
    }

    fn random_secrets(rng: &mut impl CryptoRngCore) -> ReceiverSecrets {
        ReceiverSecrets::new(&BitVector::random(rng), rng)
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
}
