//! [`Zeroize`] wrapper for the `blstrs` scalars holding CKD secrets.
//!
//! [`blstrs::Scalar`] is [`Copy`] and does not implement [`Zeroize`], so secrets are
//! wrapped here and held in [`Zeroizing`](zeroize::Zeroizing) to get a volatile overwrite on drop.
//! Zeroization stays *best-effort*: [`Copy`] semantics mean every read of the value
//! produces a fresh copy (function arguments, register spills, temporaries inside
//! `blstrs`' arithmetic) that the wrapper cannot reach. Only the wrapped location
//! is guaranteed to be cleared.

use core::ptr;
use digest::consts::U48;
use digest::generic_array::GenericArray;
use elliptic_curve::Field;
use elliptic_curve::hash2curve::FromOkm;
use std::sync::atomic;
use zeroize::Zeroize;

#[derive(Default, Clone)]
pub struct ScalarWrapper(pub(crate) blstrs::Scalar);

impl_secret_debug!(ScalarWrapper);

impl Zeroize for ScalarWrapper {
    /// Implementation based on the zeroize crate, which guarantees the value
    /// becomes 0 when the function is called by ensuring the compiler does not
    /// optimize the function away
    /// See <https://docs.rs/zeroize/latest/zeroize/#what-guarantees-does-this-crate-provide>
    /// for more details
    /// TODO(#238): push this feature upstream
    // Clippy 1.93's `volatile_composites` / `borrow_as_ptr` lints flag the
    // composite `write_volatile` and the implicit borrow respectively. The
    // existing approach is a known best-effort pattern (see issue #238)
    // pending an upstream fix in `zeroize`; don't change the zeroization
    // behavior in a routine version bump.
    #[allow(clippy::volatile_composites, clippy::borrow_as_ptr)]
    fn zeroize(&mut self) {
        // SAFETY: `&mut self.0` is a valid, properly aligned, exclusive pointer
        // to an initialized `blstrs::Scalar` (it borrows a live field through
        // `&mut self`), so the `write_volatile` is sound. The overwriting value
        // is itself fully initialized via `Scalar::default()`.
        unsafe {
            ptr::write_volatile(&mut self.0, blstrs::Scalar::default());
        }
        atomic::compiler_fence(atomic::Ordering::SeqCst);
    }
}

impl ScalarWrapper {
    // Based on https://github.com/arkworks-rs/algebra/blob/c6f9284c17df00c50d954a5fe1c72dd4a5698103/ff/src/fields/prime.rs#L72
    // Converts `bytes` into a `Scalar` by interpreting the input as
    // an integer in big-endian and then converting the result to Scalar
    // which implicitly does modular reduction
    fn from_be_bytes_mod_order(bytes: &[u8]) -> Self {
        let mut res = blstrs::Scalar::ZERO;

        let mut count = 0;
        let mut remainder = 0;
        for byte in bytes {
            remainder = (remainder << 8) + u64::from(*byte);
            count += 1;
            if count == 8 {
                res = res.shl(64) + blstrs::Scalar::from(remainder);
                remainder = 0;
                count = 0;
            }
        }
        if count > 0 {
            res = res.shl(count * 8) + blstrs::Scalar::from(remainder);
        }
        Self(res)
    }
}

// Follows https://github.com/zkcrypto/bls12_381/blob/6bb96951d5c2035caf4989b6e4a018435379590f/src/hash_to_curve/map_scalar.rs
impl FromOkm for ScalarWrapper {
    // ceil(log2(p)) = 255, m = 1, k = 128.
    type Length = U48;

    fn from_okm(okm: &GenericArray<u8, Self::Length>) -> Self {
        Self::from_be_bytes_mod_order(okm)
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use crate::confidential_key_derivation::SigningShare;
    use crate::confidential_key_derivation::scalar_wrapper::ScalarWrapper;
    use crate::test_utils::MockCryptoRng;
    use elliptic_curve::Field;
    use rand::RngExt as _;
    use rand_core::{Rng, SeedableRng};
    use rstest::rstest;
    use zeroize::Zeroize;

    #[test]
    // This test only makes sense if `overflow-checks` are enabled
    // This is guaranteed by the `test_verify_overflow_failure` below
    fn test_stress_test_scalar_from_le_bytes_mod_order() {
        // empty case
        ScalarWrapper::from_be_bytes_mod_order(&[]);
        let mut rng = MockCryptoRng::seed_from_u64(42);
        for _ in 0..1000 {
            let len = rng.random_range(1..10000);
            let mut bytes = vec![0; len];
            rng.fill_bytes(&mut bytes);
            ScalarWrapper::from_be_bytes_mod_order(&bytes);
        }
    }

    #[rstest]
    #[case::seven_bytes(&[1, 2, 3, 4, 5, 6, 7], blstrs::Scalar::from(0x0001_0203_0405_0607_u64))]
    #[case::three_bytes(&[1, 2, 3], blstrs::Scalar::from(0x0001_0203_u64))]
    #[case::nine_bytes(
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        blstrs::Scalar::from(0x0102_0304_0506_0708_u64).shl(8) + blstrs::Scalar::from(9u64),
    )]
    fn test_from_be_bytes_mod_order_non_aligned(
        #[case] bytes: &[u8],
        #[case] expected: blstrs::Scalar,
    ) {
        let result = ScalarWrapper::from_be_bytes_mod_order(bytes);
        assert_eq!(result.0, expected);
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    // This test guarantees that `overflow-checks` are enabled
    fn test_verify_overflow_failure() {
        let mut a = u64::MAX - 123;
        let mut rng = MockCryptoRng::seed_from_u64(42);
        // Required to avoid clippy detecting the overflow
        let b = rng.random_range(124..10000);
        a += b;
        assert!(a > 0);
    }

    #[test]
    fn scalar_wrapper__should_be_zero_after_zeroize() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let mut wrapper = ScalarWrapper(blstrs::Scalar::random(&mut rng));
        assert_ne!(wrapper.0, blstrs::Scalar::ZERO);

        // When
        wrapper.zeroize();

        // Then
        assert_eq!(wrapper.0, blstrs::Scalar::ZERO);
    }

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
