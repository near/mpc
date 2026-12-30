use crate::confidential_key_derivation::scalar_wrapper::ScalarWrapper;
use crate::confidential_key_derivation::{self, ElementG1, ElementG2, Signature, VerifyingKey};
use crate::crypto::ciphersuite::{BytesOrder, ScalarSerializationFormat};
use crate::crypto::constants::NEAR_CKD_DOMAIN;
use blstrs::{G1Affine, G2Affine};
use elliptic_curve::consts::{U16, U48};
use elliptic_curve::group::CurveAffine;
use hash2curve::ExpandMsgXmd;
use pairing::{MillerLoopResult as _, MultiMillerLoop as _};
use rand_core::CryptoRng;
use sha2::Sha256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BLS12381SHA256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BLS12381G2Group;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BLS12381G1Group;

#[derive(Clone, Copy)]
pub struct BLS12381ScalarField;

pub use blstrs;
pub use blstrs::G1Projective;
pub use blstrs::G2Projective;
pub use elliptic_curve::{Field, Group};

use crate::confidential_key_derivation::Scalar;

impl ScalarSerializationFormat for BLS12381SHA256 {
    fn bytes_order() -> BytesOrder {
        BytesOrder::LittleEndian
    }
}

impl crate::Ciphersuite for BLS12381SHA256 {}

const CONTEXT_STRING: &str = "NEAR-BLS12381-G2-SHA256-v1";

// We are currently not using all the functionality. Therefore,
// I implemented only those that we use.
impl frost_core::Ciphersuite for BLS12381SHA256 {
    const ID: &'static str = CONTEXT_STRING;

    type Group = BLS12381G2Group;

    type HashOutput = [u8; 64];

    type SignatureSerialization = [u8; 64];

    #[allow(unused)]
    fn H1(m: &[u8]) -> <<Self::Group as frost_core::Group>::Field as frost_core::Field>::Scalar {
        unimplemented!()
    }

    #[allow(unused)]
    fn H2(m: &[u8]) -> <<Self::Group as frost_core::Group>::Field as frost_core::Field>::Scalar {
        unimplemented!()
    }

    #[allow(unused)]
    fn H3(m: &[u8]) -> <<Self::Group as frost_core::Group>::Field as frost_core::Field>::Scalar {
        unimplemented!()
    }

    #[allow(unused)]
    fn H4(m: &[u8]) -> Self::HashOutput {
        unimplemented!()
    }

    #[allow(unused)]
    fn H5(_m: &[u8]) -> Self::HashOutput {
        unimplemented!()
    }

    fn HDKG(
        m: &[u8],
    ) -> Option<<<Self::Group as frost_core::Group>::Field as frost_core::Field>::Scalar> {
        Some(hash_to_scalar(&[CONTEXT_STRING.as_bytes(), b"dkg"], m))
    }

    #[allow(unused)]
    fn HID(
        m: &[u8],
    ) -> Option<<<Self::Group as frost_core::Group>::Field as frost_core::Field>::Scalar> {
        unimplemented!()
    }
}

impl frost_core::Field for BLS12381ScalarField {
    type Scalar = Scalar;

    type Serialization = [u8; 32];

    fn zero() -> Self::Scalar {
        Scalar::ZERO
    }

    fn one() -> Self::Scalar {
        Scalar::ONE
    }

    fn invert(scalar: &Self::Scalar) -> Result<Self::Scalar, frost_core::FieldError> {
        scalar
            .invert()
            .into_option()
            .ok_or(frost_core::FieldError::InvalidZeroScalar)
    }

    fn random<R: CryptoRng>(rng: &mut R) -> Self::Scalar {
        Scalar::random(rng)
    }

    fn serialize(scalar: &Self::Scalar) -> Self::Serialization {
        scalar.to_bytes_le()
    }

    fn deserialize(buf: &Self::Serialization) -> Result<Self::Scalar, frost_core::FieldError> {
        Scalar::from_bytes_le(buf)
            .into_option()
            .ok_or(frost_core::FieldError::MalformedScalar)
    }

    fn little_endian_serialize(scalar: &Self::Scalar) -> Self::Serialization {
        Self::serialize(scalar)
    }
}

// Taken from blstrs, unfortunately not public
const COMPRESSED_SIZE_G2: usize = 96;

impl frost_core::Group for BLS12381G2Group {
    type Field = BLS12381ScalarField;

    type Element = blstrs::G2Projective;

    type Serialization = [u8; COMPRESSED_SIZE_G2];

    fn cofactor() -> <Self::Field as frost_core::Field>::Scalar {
        <Self::Field as frost_core::Field>::Scalar::ONE
    }

    fn identity() -> Self::Element {
        Self::Element::identity()
    }

    fn generator() -> Self::Element {
        Self::Element::generator()
    }

    fn serialize(element: &Self::Element) -> Result<Self::Serialization, frost_core::GroupError> {
        if element.is_identity().into() {
            Err(frost_core::GroupError::InvalidIdentityElement)
        } else {
            Ok(element.to_compressed())
        }
    }

    fn deserialize(buf: &Self::Serialization) -> Result<Self::Element, frost_core::GroupError> {
        Self::Element::from_compressed(buf).into_option().map_or(
            Err(frost_core::GroupError::MalformedElement),
            |point| {
                if point.is_identity().into() {
                    Err(frost_core::GroupError::InvalidIdentityElement)
                } else {
                    Ok(point)
                }
            },
        )
    }
}

// Taken from blstrs, unfortunately not public
const COMPRESSED_SIZE_G1: usize = 48;

impl frost_core::Group for BLS12381G1Group {
    type Field = BLS12381ScalarField;

    type Element = blstrs::G1Projective;

    type Serialization = [u8; COMPRESSED_SIZE_G1];

    fn cofactor() -> <Self::Field as frost_core::Field>::Scalar {
        <Self::Field as frost_core::Field>::Scalar::ONE
    }

    fn identity() -> Self::Element {
        Self::Element::identity()
    }

    fn generator() -> Self::Element {
        Self::Element::generator()
    }

    fn serialize(element: &Self::Element) -> Result<Self::Serialization, frost_core::GroupError> {
        if element.is_identity().into() {
            Err(frost_core::GroupError::InvalidIdentityElement)
        } else {
            Ok(element.to_compressed())
        }
    }

    fn deserialize(buf: &Self::Serialization) -> Result<Self::Element, frost_core::GroupError> {
        Self::Element::from_compressed(buf).into_option().map_or(
            Err(frost_core::GroupError::MalformedElement),
            |point| {
                if point.is_identity().into() {
                    Err(frost_core::GroupError::InvalidIdentityElement)
                } else {
                    Ok(point)
                }
            },
        )
    }
}

pub(crate) fn check_valid_point_g1(p: G1Affine) -> bool {
    (p.is_on_curve() & p.is_torsion_free()).into()
}

pub(crate) fn check_valid_point_g2(p: G2Affine) -> bool {
    (p.is_on_curve() & p.is_torsion_free()).into()
}

/// BLS signature verification
/// following the standard in <https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-05.html#name-coreverify>
pub fn verify_signature(
    verifying_key: &VerifyingKey,
    msg: &[u8],
    signature: &Signature,
) -> Result<(), frost_core::Error<BLS12381SHA256>> {
    let element1: G1Affine = signature.into();
    if !check_valid_point_g1(element1) || element1.is_identity().into() {
        return Err(frost_core::Error::InvalidSignature);
    }
    let element2: G2Affine = verifying_key.to_element().into();
    if !check_valid_point_g2(element2) || element2.is_identity().into() {
        return Err(frost_core::Error::MalformedVerifyingKey);
    }

    // Concatenate the master public key (96 bytes) in the hash computation
    // H(pk || app_id) when H is a random oracle
    let hash_point = confidential_key_derivation::hash_app_id_with_pk(verifying_key, msg);

    if pairing_eq(
        &(hash_point, verifying_key.to_element()),
        &(*signature, ElementG2::generator()),
    ) {
        Ok(())
    } else {
        Err(frost_core::Error::InvalidSignature)
    }
}

pub fn hash_to_curve(bytes: &[u8]) -> ElementG1 {
    G1Projective::hash_to_curve(bytes, NEAR_CKD_DOMAIN, &[])
}

// From https://github.com/ZcashFoundation/frost/blob/3ffc19d8f473d5bc4e07ed41bc884bdb42d6c29f/frost-secp256k1/src/lib.rs#L161
fn hash_to_scalar(domain: &[&[u8]], msg: &[u8]) -> Scalar {
    // Security level k = 128 bits (16 bytes), L = 48 bytes per field element.
    let [u] = hash2curve::hash_to_field::<1, ExpandMsgXmd<Sha256>, U16, ScalarWrapper, U48>(
        &[msg],
        domain,
    )
    .expect("should never return error according to error cases described in ExpandMsgXmd");
    u.0
}

// Checks that e(a1, b1) . e(a2, b2) .. = 1
pub(crate) fn multi_miller_loop(points: &[(ElementG1, ElementG2)]) -> bool {
    let points: Vec<_> = points
        .iter()
        .map(|(a, b)| {
            (
                blstrs::G1Affine::from(a),
                blstrs::G2Prepared::from(blstrs::G2Affine::from(b)),
            )
        })
        .collect();
    let refs: Vec<_> = points.iter().map(|(a, b)| (a, b)).collect();
    blstrs::Bls12::multi_miller_loop(refs.as_slice())
        .final_exponentiation()
        .is_identity()
        .into()
}

/// Checks that `e(lhs.0, lhs.1) = e(rhs.0, rhs.1)`.
pub(crate) fn pairing_eq(lhs: &(ElementG1, ElementG2), rhs: &(ElementG1, ElementG2)) -> bool {
    multi_miller_loop(&[*lhs, (-rhs.0, rhs.1)])
}

#[cfg(test)]
mod tests {
    use elliptic_curve::array::Array;
    use elliptic_curve::ops::Reduce;
    use elliptic_curve::{Field, Group};
    use frost_core::Ciphersuite as _;
    use rand_core::SeedableRng;

    use crate::confidential_key_derivation::Scalar;
    use crate::confidential_key_derivation::scalar_wrapper::ScalarWrapper;
    use crate::test_utils::MockCryptoRng;
    use crate::{
        confidential_key_derivation::{
            self, ElementG2, VerifyingKey,
            ciphersuite::{self, BLS12381SHA256},
        },
        test_utils,
    };

    #[test]
    fn check_bls12381_g2_sha256_common_traits() {
        test_utils::check_common_traits_for_type(&BLS12381SHA256);
    }

    // Taken from bls12_381 implementation https://github.com/zkcrypto/bls12_381/blob/6bb96951d5c2035caf4989b6e4a018435379590f/src/hash_to_curve/map_scalar.rs#L26
    #[test]
    fn test_hash_to_scalar() {
        let tests: &[(&[u8], &str)] = &[
            (
                &[0u8; 48],
                "Scalar(0x0000000000000000000000000000000000000000000000000000000000000000)",
            ),
            (
                b"aaaaaabbbbbbccccccddddddeeeeeeffffffgggggghhhhhh",
                "Scalar(0x2228450bf55d8fe62395161bd3677ff6fc28e45b89bc87e02a818eda11a8c5da)",
            ),
            (
                b"111111222222333333444444555555666666777777888888",
                "Scalar(0x4aa543cbd2f0c8f37f8a375ce2e383eb343e7e3405f61e438b0a15fb8899d1ae)",
            ),
        ];
        for (input, expected) in tests {
            let output = format!(
                "{:?}",
                <ScalarWrapper as Reduce<_>>::reduce(&Array::try_from(*input).unwrap()).0
            );
            assert_eq!(&output, expected);
        }
    }

    #[test]
    fn test_verify_signature() {
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let g2 = ElementG2::generator();
        let g2x = g2 * x;
        let hm = confidential_key_derivation::hash_app_id_with_pk(
            &VerifyingKey::new(g2x),
            b"hello world",
        );
        let sigma = hm * x;

        assert!(
            ciphersuite::verify_signature(&VerifyingKey::new(g2x), b"hello world", &sigma).is_ok()
        );
    }

    #[test]
    fn test_verify_signature_invalid() {
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let g2 = ElementG2::generator();
        let g2x = g2 * Scalar::ZERO;
        let hm = confidential_key_derivation::hash_app_id_with_pk(
            &VerifyingKey::new(g2x),
            b"hello world",
        );
        let sigma = hm * x;

        assert_eq!(
            ciphersuite::verify_signature(&VerifyingKey::new(g2x), b"hello world", &sigma)
                .unwrap_err(),
            frost_core::Error::MalformedVerifyingKey
        );

        let g2x = g2 * x;
        let sigma = hm * Scalar::ZERO;
        assert_eq!(
            ciphersuite::verify_signature(&VerifyingKey::new(g2x), b"hello world", &sigma)
                .unwrap_err(),
            frost_core::Error::InvalidSignature
        );
    }

    #[test]
    #[expect(non_snake_case)]
    fn verify_signature__should_reject_signature_under_another_key() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let y = Scalar::random(&mut rng);
        let verifying_key = VerifyingKey::new(ElementG2::generator() * x);
        let sigma =
            confidential_key_derivation::hash_app_id_with_pk(&verifying_key, b"hello world") * y;

        // When
        let result = ciphersuite::verify_signature(&verifying_key, b"hello world", &sigma);

        // Then
        assert_eq!(result.unwrap_err(), frost_core::Error::InvalidSignature);
    }

    /// The DKG proof-of-knowledge challenge must not change across versions, or nodes on
    /// different versions reject each other's proofs.
    #[test]
    #[expect(non_snake_case)]
    fn hdkg__should_match_fixed_vector() {
        // Given
        let message = b"hello world";

        // When
        let challenge = BLS12381SHA256::HDKG(message).unwrap();

        // Then
        assert_eq!(
            format!("{challenge:?}"),
            "Scalar(0x37b081a5b149e746bc8646a99da5817dbb63cbb3b3dc4d84c037f81e1ce180d6)"
        );
    }
}
