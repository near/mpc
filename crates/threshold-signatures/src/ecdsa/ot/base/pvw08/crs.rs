use k256::{
    Secp256k1,
    elliptic_curve::{
        Group as _,
        hash2curve::{ExpandMsgXmd, GroupDigest},
    },
};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable};

use crate::{
    crypto::{constants::NEAR_PVW08_CRS_DOMAIN, session_id::SessionId},
    ecdsa::ProjectivePoint,
    errors::ProtocolError,
    participants::Participant,
};

/// Common reference string `(g0, h0, g1, h1)` of the dual-mode cryptosystem.
///
/// Outside tests, the only constructor is [`Crs::derive`], so nobody knows the
/// discrete logarithms relating the four points and the string is in messy
/// mode except with negligible probability.
pub struct Crs {
    g0: ProjectivePoint,
    h0: ProjectivePoint,
    g1: ProjectivePoint,
    h1: ProjectivePoint,
}

impl Crs {
    /// Derives the string from the session identifier and the two parties.
    ///
    /// Both parties must use the same `sid`, `sender` and `receiver`.
    pub fn derive(
        sid: &SessionId,
        sender: Participant,
        receiver: Participant,
    ) -> Result<Self, ProtocolError> {
        // Every field has a fixed size, so the encoding is injective.
        let (sender, receiver) = (sender.bytes(), receiver.bytes());
        let point = |index: u8| {
            let point = hash_to_curve(
                NEAR_PVW08_CRS_DOMAIN,
                &[sid.as_ref(), &sender, &receiver, &[index]],
            )?;
            if point.is_identity().into() {
                return Err(ProtocolError::IdentityElement);
            }
            Ok(point)
        };
        Ok(Self {
            g0: point(0)?,
            h0: point(1)?,
            g1: point(2)?,
            h1: point(3)?,
        })
    }

    /// Returns `(g0, h0)` if `choice` is 0 and `(g1, h1)` otherwise, in constant time.
    pub fn branch(&self, choice: Choice) -> (ProjectivePoint, ProjectivePoint) {
        (
            ProjectivePoint::conditional_select(&self.g0, &self.g1, choice),
            ProjectivePoint::conditional_select(&self.h0, &self.h1, choice),
        )
    }
}

#[cfg(test)]
impl Crs {
    /// Samples a messy-mode string together with its trapdoor.
    pub fn messy_with_trapdoor(rng: &mut impl rand_core::CryptoRngCore) -> (Self, MessyTrapdoor) {
        let g0 = ProjectivePoint::GENERATOR * random_nonzero(rng);
        let g1 = ProjectivePoint::GENERATOR * random_nonzero(rng);
        let x0 = random_nonzero(rng);
        let x1 = random_nonzero(rng);
        let crs = Self {
            g0,
            h0: g0 * x0,
            g1,
            h1: g1 * x1,
        };
        (crs, MessyTrapdoor { x0, x1 })
    }

    /// Samples a decryption-mode string together with its trapdoor.
    pub fn decryption_mode_with_trapdoor(
        rng: &mut impl rand_core::CryptoRngCore,
    ) -> (Self, DecryptionTrapdoor) {
        let g0 = ProjectivePoint::GENERATOR * random_nonzero(rng);
        let ratio = random_nonzero(rng);
        let x = random_nonzero(rng);
        let g1 = g0 * ratio;
        let crs = Self {
            g0,
            h0: g0 * x,
            g1,
            h1: g1 * x,
        };
        (crs, DecryptionTrapdoor { ratio })
    }
}

/// The exponent `ratio` with `g1 = ratio * g0` and `h1 = ratio * h0`.
#[cfg(test)]
pub struct DecryptionTrapdoor {
    ratio: crate::ecdsa::Scalar,
}

#[cfg(test)]
impl DecryptionTrapdoor {
    /// Maps the exponent of a public key on branch `choice` to its exponent
    /// on the other branch.
    pub fn exponent_on_other_branch(
        &self,
        choice: Choice,
        exponent: &crate::ecdsa::Scalar,
    ) -> crate::ecdsa::Scalar {
        let inverse = self.ratio.invert().unwrap();
        let (down, up) = (inverse * exponent, self.ratio * exponent);
        crate::ecdsa::Scalar::conditional_select(&down, &up, choice)
    }
}

#[cfg(test)]
fn random_nonzero(rng: &mut impl rand_core::CryptoRngCore) -> crate::ecdsa::Scalar {
    frost_core::random_nonzero::<crate::ecdsa::Secp256K1Sha256, _>(rng)
}

/// The exponents `x0` and `x1` with `h0 = x0 * g0` and `h1 = x1 * g1`.
#[cfg(test)]
pub struct MessyTrapdoor {
    x0: crate::ecdsa::Scalar,
    x1: crate::ecdsa::Scalar,
}

#[cfg(test)]
impl MessyTrapdoor {
    /// Tells, for each branch, whether the public key `(p, q)` is a common
    /// multiple of that branch's pair, i.e. whether its key can be recovered.
    pub fn decryptable_branches(&self, p: &ProjectivePoint, q: &ProjectivePoint) -> [bool; 2] {
        [*q == *p * self.x0, *q == *p * self.x1]
    }
}

/// Hashes the concatenation of `msg` with the RFC 9380 suite
/// `secp256k1_XMD:SHA-256_SSWU_RO_`.
fn hash_to_curve(dst: &[u8], msg: &[&[u8]]) -> Result<ProjectivePoint, ProtocolError> {
    Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(msg, &[dst])
        .map_err(|_| ProtocolError::HashingError)
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use frost_core::Group;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use rstest::rstest;

    use super::*;
    use crate::{crypto::hash, ecdsa::Secp256K1Group};

    const SENDER: u32 = 0;
    const RECEIVER: u32 = 1;

    fn session_id(seed: u64) -> SessionId {
        hash::hash(&seed).unwrap().into()
    }

    fn derive(sid: &SessionId, sender: u32, receiver: u32) -> Crs {
        Crs::derive(sid, Participant::from(sender), Participant::from(receiver)).unwrap()
    }

    fn points(crs: &Crs) -> [ProjectivePoint; 4] {
        [crs.g0, crs.h0, crs.g1, crs.h1]
    }

    /// Vector of [RFC 9380, Appendix J.8.1](https://www.rfc-editor.org/rfc/rfc9380.html#appendix-J.8.1)
    /// for the empty message.
    #[test]
    fn hash_to_curve__should_match_rfc9380_test_vector() {
        // Given
        let dst = b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_";

        // When
        let point = hash_to_curve(dst, &[b""]).unwrap();

        // Then
        let encoded = point.to_affine().to_encoded_point(false);
        let (x, y) = (encoded.x().unwrap(), encoded.y().unwrap());
        assert_eq!(
            [hex::encode(x), hex::encode(y)],
            [
                "c1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346",
                "64fa678e07ae116126f08b022a94af6de15985c996c3a91b64c406a960e51067",
            ]
        );
    }

    #[test]
    fn hash_to_curve__should_concatenate_message_parts() {
        // Given
        let dst = b"dst";

        // When
        let split = hash_to_curve(dst, &[b"ab", b"c"]).unwrap();
        let joined = hash_to_curve(dst, &[b"abc"]).unwrap();

        // Then
        assert_eq!(split, joined);
    }

    #[test]
    fn derive__should_yield_distinct_non_identity_points() {
        // Given
        let sid = session_id(1);

        // When
        let crs = derive(&sid, SENDER, RECEIVER);

        // Then
        let points = points(&crs);
        for (i, point) in points.iter().enumerate() {
            assert_ne!(*point, ProjectivePoint::IDENTITY);
            for other in points.iter().skip(i + 1) {
                assert_ne!(point, other);
            }
        }
    }

    #[rstest]
    #[case::other_sid(2, SENDER, RECEIVER)]
    #[case::swapped_roles(1, RECEIVER, SENDER)]
    #[case::other_sender(1, 2, RECEIVER)]
    #[case::other_receiver(1, SENDER, 2)]
    fn derive__should_yield_unrelated_strings_when_an_input_differs(
        #[case] seed: u64,
        #[case] sender: u32,
        #[case] receiver: u32,
    ) {
        // Given
        let sid = session_id(1);
        let other_sid = session_id(seed);

        // When
        let crs = derive(&sid, SENDER, RECEIVER);
        let other_crs = derive(&other_sid, sender, receiver);

        // Then
        for point in points(&crs) {
            assert!(!points(&other_crs).contains(&point));
        }
    }

    #[test]
    fn derive__should_match_snapshot() {
        // Given
        let sid = session_id(1);

        // When
        let crs = derive(&sid, SENDER, RECEIVER);

        // Then
        let serialized = points(&crs).map(|point| {
            let bytes = Secp256K1Group::serialize(&point).unwrap();
            hex::encode(bytes)
        });
        insta::assert_json_snapshot!(serialized);
    }

    #[test]
    fn branch__should_select_the_pair_of_the_choice_bit() {
        // Given
        let crs = derive(&session_id(1), SENDER, RECEIVER);

        // When
        let branch0 = crs.branch(Choice::from(0));
        let branch1 = crs.branch(Choice::from(1));

        // Then
        assert_eq!(branch0, (crs.g0, crs.h0));
        assert_eq!(branch1, (crs.g1, crs.h1));
    }
}
