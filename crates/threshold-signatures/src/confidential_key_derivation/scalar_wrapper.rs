//! Gives [`blstrs::Scalar`] the [`Reduce`] impl that `hash_to_field` requires.

use elliptic_curve::array::Array;
use elliptic_curve::consts::U48;
use elliptic_curve::ops::Reduce;

pub struct ScalarWrapper(pub(crate) blstrs::Scalar);

// Follows https://github.com/zkcrypto/bls12_381/blob/6bb96951d5c2035caf4989b6e4a018435379590f/src/hash_to_curve/map_scalar.rs
// ceil(log2(p)) = 255, m = 1, k = 128, so L = 48.
impl Reduce<Array<u8, U48>> for ScalarWrapper {
    fn reduce(okm: &Array<u8, U48>) -> Self {
        Self(blstrs::Scalar::from_be_bytes_mod_order(okm))
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use crate::confidential_key_derivation::SigningShare;
    use crate::test_utils::MockCryptoRng;
    use elliptic_curve::Field;
    use rand_core::SeedableRng;
    use zeroize::Zeroize;

    #[test]
    fn signing_share__should_be_zero_after_zeroize() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let mut share = SigningShare::new(blstrs::Scalar::random(&mut rng));
        assert_ne!(share.to_scalar(), blstrs::Scalar::ZERO);

        // When
        share.zeroize();

        // Then
        assert_eq!(share.to_scalar(), blstrs::Scalar::ZERO);
    }
}
