use frost_core::keys::CoefficientCommitment;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::crs::Crs;
use crate::{Ciphersuite, Element, Scalar};

/// The receiver's choice bits and secret exponents for a batch of transfers.
#[derive(ZeroizeOnDrop)]
pub struct ReceiverSecrets<C: Ciphersuite>
where
    Scalar<C>: Zeroize,
{
    /// One bit per transfer, each 0 or 1.
    choices: Vec<u8>,
    exponents: Vec<Scalar<C>>,
}

impl<C: Ciphersuite> ReceiverSecrets<C>
where
    Scalar<C>: Zeroize,
{
    /// Takes one choice bit per transfer and samples an exponent for each.
    pub fn new(choices: impl IntoIterator<Item = Choice>, rng: &mut impl CryptoRngCore) -> Self {
        let choices: Vec<u8> = choices
            .into_iter()
            .map(|choice| choice.unwrap_u8())
            .collect();
        // A zero exponent would yield the identity, which the sender rejects.
        let exponents = choices
            .iter()
            .map(|_| frost_core::random_nonzero::<C, _>(rng))
            .collect();
        Self { choices, exponents }
    }

    /// Computes the public key of every transfer: the pair of the chosen
    /// branch of `crs`, raised to the transfer's exponent.
    pub fn public_keys(&self, crs: &Crs<C>) -> Vec<ReceiverPublicKey<C>>
    where
        Element<C>: ConditionallySelectable,
    {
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
#[serde(bound = "C: Ciphersuite")]
pub struct ReceiverPublicKey<C: Ciphersuite> {
    p: CoefficientCommitment<C>,
    q: CoefficientCommitment<C>,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use frost_core::{Group, VerifyingKey};
    use rand::SeedableRng;

    use super::*;
    use crate::{
        ecdsa::{
            Secp256K1Group, Secp256K1Sha256,
            pvw08::{PublicInfo, SessionId},
        },
        participants::Participant,
        test_utils::MockCryptoRng,
    };

    type C = Secp256K1Sha256;

    fn hashed_crs() -> Crs<C> {
        let key = VerifyingKey::<C>::new(Secp256K1Group::generator());
        let sid = SessionId::derive(&key, PublicInfo::new(b"info")).unwrap();
        Crs::derive(&sid, Participant::from(0u32), Participant::from(1u32)).unwrap()
    }

    fn random_secrets(batch_size: usize, rng: &mut impl CryptoRngCore) -> ReceiverSecrets<C> {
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
        let secrets = ReceiverSecrets::<C>::new(choices.map(Choice::from), &mut rng);

        // Then
        assert_eq!(secrets.choices, choices);
        assert_eq!(secrets.exponents.len(), choices.len());
    }

    #[test]
    fn public_keys__should_be_decryptable_on_the_chosen_branch_only() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let (crs, trapdoor) = Crs::<C>::messy_with_trapdoor(&mut rng);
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
        let decoded: Vec<ReceiverPublicKey<C>> = rmp_serde::from_slice(&bytes).unwrap();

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
