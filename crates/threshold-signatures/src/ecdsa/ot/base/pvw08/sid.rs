use frost_core::VerifyingKey;

use crate::{
    Ciphersuite,
    crypto::{
        constants::NEAR_PVW08_SID_DOMAIN,
        hash::{self, HashOutput},
    },
    errors::ProtocolError,
};

/// Session identifier of the protocol.
///
/// The only constructor is [`SessionId::derive`].
/// It gives the fixed size that the specification requires.
pub struct SessionId(HashOutput);

impl SessionId {
    /// Hashes the master public key of the signing session with `public_info`.
    pub fn derive<C: Ciphersuite>(
        master_public_key: &VerifyingKey<C>,
        public_info: PublicInfo<'_>,
    ) -> Result<Self, ProtocolError> {
        let key = master_public_key
            .serialize()
            .map_err(|_| ProtocolError::PointSerialization)?;
        hash::hash(&(NEAR_PVW08_SID_DOMAIN, key, public_info.0)).map(Self)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// Public information bound into the session identifier.
///
/// Both parties must use the same value.
#[derive(Clone, Copy)]
pub struct PublicInfo<'a>(&'a [u8]);

impl<'a> PublicInfo<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use frost_core::Group;
    use k256::Scalar;
    use rstest::rstest;

    use super::*;
    use crate::ecdsa::{Secp256K1Group, Secp256K1Sha256};

    fn derive(master_secret: u64, public_info: &[u8]) -> SessionId {
        let point = Secp256K1Group::generator() * Scalar::from(master_secret);
        let key = VerifyingKey::<Secp256K1Sha256>::new(point);
        SessionId::derive(&key, PublicInfo::new(public_info)).unwrap()
    }

    #[test]
    fn derive__should_be_deterministic() {
        // Given
        let public_info = b"info";

        // When
        let first = derive(1, public_info);
        let second = derive(1, public_info);

        // Then
        assert_eq!(first.as_bytes(), second.as_bytes());
    }

    #[rstest]
    #[case::other_key(2, b"info")]
    #[case::other_public_info(1, b"info'")]
    fn derive__should_differ_for_different_inputs(
        #[case] master_secret: u64,
        #[case] public_info: &[u8],
    ) {
        // Given
        let sid = derive(1, b"info");

        // When
        let other_sid = derive(master_secret, public_info);

        // Then
        assert_ne!(sid.as_bytes(), other_sid.as_bytes());
    }

    #[test]
    fn derive__should_match_snapshot() {
        // Given
        let public_info = b"info";

        // When
        let sid = derive(1, public_info);

        // Then
        insta::assert_snapshot!(hex::encode(sid.as_bytes()));
    }
}
