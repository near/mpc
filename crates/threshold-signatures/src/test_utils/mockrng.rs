use rand::{TryCryptoRng, TryRng};
use rand_chacha::{ChaCha12Rng, rand_core::SeedableRng};
use std::convert::Infallible;

/// Used for deterministic Rngs and only in testing
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockCryptoRng(ChaCha12Rng);

impl SeedableRng for MockCryptoRng {
    type Seed = [u8; 32];
    fn seed_from_u64(seed: u64) -> Self {
        Self(ChaCha12Rng::seed_from_u64(seed))
    }

    fn from_seed(seed: Self::Seed) -> Self {
        Self(ChaCha12Rng::from_seed(seed))
    }
}

impl TryRng for MockCryptoRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        self.0.try_next_u32()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0.try_next_u64()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        self.0.try_fill_bytes(dest)
    }
}

impl TryCryptoRng for MockCryptoRng {}
