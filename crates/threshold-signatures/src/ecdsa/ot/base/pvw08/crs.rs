use k256::{
    Secp256k1,
    elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest},
};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable};

use super::SessionId;
use crate::{
    Ciphersuite, Element, crypto::constants::NEAR_PVW08_CRS_DOMAIN, ecdsa::Secp256K1Sha256,
    errors::ProtocolError, participants::Participant,
};

/// Common reference string `(g0, h0, g1, h1)` of the dual-mode cryptosystem.
///
/// The only constructor is [`Crs::derive`], so nobody knows the discrete
/// logarithms relating the four points and the string is in messy mode except
/// with negligible probability.
pub struct Crs<C: Ciphersuite> {
    g0: Element<C>,
    h0: Element<C>,
    g1: Element<C>,
    h1: Element<C>,
}

impl<C: HashToElement> Crs<C> {
    /// Derives the string from the session identifier and the two parties.
    ///
    /// Both parties must use the same `sid`, `sender` and `receiver`.
    pub fn derive(
        sid: &SessionId,
        sender: Participant,
        receiver: Participant,
    ) -> Result<Self, ProtocolError> {
        // The fixed-width suffix makes the encoding injective.
        let (sender, receiver) = (sender.bytes(), receiver.bytes());
        let point = |index: u8| {
            C::hash_to_element(
                NEAR_PVW08_CRS_DOMAIN,
                &[sid.as_bytes(), &sender, &receiver, &[index]],
            )
        };
        Ok(Self {
            g0: point(0)?,
            h0: point(1)?,
            g1: point(2)?,
            h1: point(3)?,
        })
    }
}

impl<C: Ciphersuite> Crs<C>
where
    Element<C>: ConditionallySelectable,
{
    /// Returns `(g0, h0)` if `choice` is 0 and `(g1, h1)` otherwise, in constant time.
    pub fn branch(&self, choice: Choice) -> (Element<C>, Element<C>) {
        (
            <Element<C>>::conditional_select(&self.g0, &self.g1, choice),
            <Element<C>>::conditional_select(&self.h0, &self.h1, choice),
        )
    }
}

#[cfg(test)]
impl<C: Ciphersuite> Crs<C> {
    /// Samples a messy-mode string together with its trapdoor.
    pub fn messy_with_trapdoor(
        rng: &mut impl rand_core::CryptoRngCore,
    ) -> (Self, MessyTrapdoor<C>) {
        let generator = <C::Group as frost_core::Group>::generator();
        let g0 = generator * frost_core::random_nonzero::<C, _>(rng);
        let g1 = generator * frost_core::random_nonzero::<C, _>(rng);
        let x0 = frost_core::random_nonzero::<C, _>(rng);
        let x1 = frost_core::random_nonzero::<C, _>(rng);
        let crs = Self {
            g0,
            h0: g0 * x0,
            g1,
            h1: g1 * x1,
        };
        (crs, MessyTrapdoor { x0, x1 })
    }
}

/// The exponents `x0` and `x1` with `h0 = x0 * g0` and `h1 = x1 * g1`.
#[cfg(test)]
pub struct MessyTrapdoor<C: Ciphersuite> {
    x0: crate::Scalar<C>,
    x1: crate::Scalar<C>,
}

#[cfg(test)]
impl<C: Ciphersuite> MessyTrapdoor<C> {
    /// Tells, for each branch, whether the public key `(p, q)` is a common
    /// multiple of that branch's pair, i.e. whether its key can be recovered.
    pub fn decryptable_branches(&self, p: &Element<C>, q: &Element<C>) -> [bool; 2] {
        [*q == *p * self.x0, *q == *p * self.x1]
    }
}

/// Hashing to a uniform group element of unknown discrete logarithm.
pub trait HashToElement: Ciphersuite {
    /// Hashes the concatenation of `msg` under the domain separation tag `domain`.
    fn hash_to_element(domain: &[u8], msg: &[&[u8]]) -> Result<Element<Self>, ProtocolError>;
}

/// RFC 9380 suite `secp256k1_XMD:SHA-256_SSWU_RO_`.
impl HashToElement for Secp256K1Sha256 {
    fn hash_to_element(domain: &[u8], msg: &[&[u8]]) -> Result<Element<Self>, ProtocolError> {
        Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(msg, &[domain])
            .map_err(|_| ProtocolError::HashingError)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use frost_core::{Group, VerifyingKey};
    use k256::{ProjectivePoint, Scalar, elliptic_curve::sec1::ToEncodedPoint};
    use rstest::rstest;

    use super::*;
    use crate::ecdsa::{Secp256K1Group, pvw08::PublicInfo};

    type C = Secp256K1Sha256;

    const SENDER: u32 = 0;
    const RECEIVER: u32 = 1;

    fn session_id(master_secret: u64) -> SessionId {
        let point = Secp256K1Group::generator() * Scalar::from(master_secret);
        let public_info = PublicInfo::new(b"info");
        SessionId::derive(&VerifyingKey::<C>::new(point), public_info).unwrap()
    }

    fn derive(sid: &SessionId, sender: u32, receiver: u32) -> Crs<C> {
        Crs::derive(sid, Participant::from(sender), Participant::from(receiver)).unwrap()
    }

    fn points(crs: &Crs<C>) -> [ProjectivePoint; 4] {
        [crs.g0, crs.h0, crs.g1, crs.h1]
    }

    #[test]
    fn hash_to_element__should_match_rfc9380_test_vector() {
        // Given
        let domain = b"QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_";

        // When
        let point = C::hash_to_element(domain, &[b""]).unwrap();

        // Then
        let encoded = point.to_affine().to_encoded_point(false);
        assert_eq!(
            hex::encode(encoded.x().unwrap()),
            "c1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346"
        );
        assert_eq!(
            hex::encode(encoded.y().unwrap()),
            "64fa678e07ae116126f08b022a94af6de15985c996c3a91b64c406a960e51067"
        );
    }

    #[test]
    fn hash_to_element__should_concatenate_message_parts() {
        // Given
        let domain = b"domain";

        // When
        let split = C::hash_to_element(domain, &[b"ab", b"c"]).unwrap();
        let joined = C::hash_to_element(domain, &[b"abc"]).unwrap();

        // Then
        assert_eq!(split, joined);
    }

    #[test]
    fn derive__should_be_deterministic() {
        // Given
        let sid = session_id(1);

        // When
        let first = derive(&sid, SENDER, RECEIVER);
        let second = derive(&sid, SENDER, RECEIVER);

        // Then
        assert_eq!(points(&first), points(&second));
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
            assert_ne!(*point, Secp256K1Group::identity());
            for other in points.iter().skip(i + 1) {
                assert_ne!(point, other);
            }
        }
    }

    #[test]
    fn derive__should_yield_unrelated_strings_for_different_sids() {
        // Given
        let sid = session_id(1);
        let other_sid = session_id(2);

        // When
        let crs = derive(&sid, SENDER, RECEIVER);
        let other_crs = derive(&other_sid, SENDER, RECEIVER);

        // Then
        for point in points(&crs) {
            assert!(!points(&other_crs).contains(&point));
        }
    }

    #[rstest]
    #[case::swapped_roles(RECEIVER, SENDER)]
    #[case::other_sender(2, RECEIVER)]
    #[case::other_receiver(SENDER, 2)]
    fn derive__should_yield_unrelated_strings_for_different_parties(
        #[case] sender: u32,
        #[case] receiver: u32,
    ) {
        // Given
        let sid = session_id(1);

        // When
        let crs = derive(&sid, SENDER, RECEIVER);
        let other_crs = derive(&sid, sender, receiver);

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
