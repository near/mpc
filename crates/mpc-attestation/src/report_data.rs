use ::attestation::REPORT_DATA_SIZE;
use borsh::{BorshDeserialize, BorshSerialize};
use derive_more::{AsRef, Deref, From};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_384};

/// Common constants for all [`ReportData`] versions.
const BINARY_VERSION_OFFSET: usize = 0;
const BINARY_VERSION_SIZE: usize = 2;
const PUBLIC_KEYS_OFFSET: usize = BINARY_VERSION_OFFSET + BINARY_VERSION_SIZE;
const PUBLIC_KEYS_HASH_SIZE: usize = 48;

const _: () = assert!(
    PUBLIC_KEYS_OFFSET + PUBLIC_KEYS_HASH_SIZE <= REPORT_DATA_SIZE,
    "Version and public keys hash must not exceed report data size."
);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
#[borsh(use_discriminant = true)]
#[repr(u16)]
pub enum ReportDataVersion {
    V1 = 1,
    V2 = 2,
}

impl ReportDataVersion {
    pub fn to_be_bytes(self) -> [u8; BINARY_VERSION_SIZE] {
        (self as u16).to_be_bytes()
    }

    pub fn from_be_bytes(bytes: [u8; BINARY_VERSION_SIZE]) -> Option<Self> {
        match u16::from_be_bytes(bytes) {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

/// Binds the keys that a node keeps on disk, for the attestation it submits to the contract.
#[derive(Debug, Clone)]
pub struct ReportDataV1 {
    tls_public_key: Ed25519PublicKey,
    account_public_key: Ed25519PublicKey,
}

/// Binds the TLS key to a boot key, which exists only in the memory of one node process, for the
/// evidence that nodes send each other. It has a version of its own so that a quote over
/// [`ReportDataV1`] can't pass for one over a boot key.
#[derive(Debug, Clone)]
pub struct ReportDataV2 {
    tls_public_key: Ed25519PublicKey,
    boot_public_key: Ed25519PublicKey,
}

#[derive(
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Deref,
    AsRef,
    From,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct Ed25519PublicKey([u8; 32]);

impl core::borrow::Borrow<[u8]> for Ed25519PublicKey {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

/// report_data_v1: [u8; 64] =
/// [version(2 bytes big endian) || sha3-384(TLS pub key || account_pubkey) || zero padding]
impl ReportDataV1 {
    pub fn new(
        tls_public_key: impl Into<Ed25519PublicKey>,
        account_public_key: impl Into<Ed25519PublicKey>,
    ) -> Self {
        Self {
            tls_public_key: tls_public_key.into(),
            account_public_key: account_public_key.into(),
        }
    }

    // Hash both TLS and account public keys and return the hash.
    pub fn to_bytes(&self) -> [u8; REPORT_DATA_SIZE] {
        lay_out(
            ReportDataVersion::V1,
            compute_public_keys_hash(
                self.tls_public_key.as_ref(),
                self.account_public_key.as_ref(),
            ),
        )
    }

    /// Parses V1 report data from bytes. Returns the hash of public keys.
    /// Note: This only extracts the hash, not the original public keys.
    pub fn from_bytes(bytes: &[u8; REPORT_DATA_SIZE]) -> [u8; PUBLIC_KEYS_HASH_SIZE] {
        // Extract hash using V1 format
        let mut hash = [0u8; PUBLIC_KEYS_HASH_SIZE];
        hash.copy_from_slice(
            &bytes[PUBLIC_KEYS_OFFSET..PUBLIC_KEYS_OFFSET + PUBLIC_KEYS_HASH_SIZE],
        );
        hash
    }
}

/// report_data_v2: [u8; 64] =
/// [version(2 bytes big endian) || sha3-384(TLS pub key || boot pub key) || zero padding]
impl ReportDataV2 {
    pub fn new(
        tls_public_key: impl Into<Ed25519PublicKey>,
        boot_public_key: impl Into<Ed25519PublicKey>,
    ) -> Self {
        Self {
            tls_public_key: tls_public_key.into(),
            boot_public_key: boot_public_key.into(),
        }
    }

    pub fn to_bytes(&self) -> [u8; REPORT_DATA_SIZE] {
        lay_out(
            ReportDataVersion::V2,
            compute_public_keys_hash(self.tls_public_key.as_ref(), self.boot_public_key.as_ref()),
        )
    }
}

/// Returns SHA3-384(tls_public_key || other_public_key).
fn compute_public_keys_hash(
    tls_public_key: impl AsRef<[u8]>,
    other_public_key: impl AsRef<[u8]>,
) -> [u8; PUBLIC_KEYS_HASH_SIZE] {
    let mut hasher = Sha3_384::new();
    hasher.update(tls_public_key.as_ref());
    hasher.update(other_public_key.as_ref());
    hasher.finalize().into()
}

fn lay_out(
    version: ReportDataVersion,
    public_keys_hash: [u8; PUBLIC_KEYS_HASH_SIZE],
) -> [u8; REPORT_DATA_SIZE] {
    let mut report_data = [0u8; REPORT_DATA_SIZE];
    report_data[BINARY_VERSION_OFFSET..BINARY_VERSION_OFFSET + BINARY_VERSION_SIZE]
        .copy_from_slice(&version.to_be_bytes());
    report_data[PUBLIC_KEYS_OFFSET..PUBLIC_KEYS_OFFSET + PUBLIC_KEYS_HASH_SIZE]
        .copy_from_slice(&public_keys_hash);
    report_data
}

#[derive(Debug, Clone)]
pub enum ReportData {
    V1(ReportDataV1),
    V2(ReportDataV2),
}
impl ReportData {
    pub fn version(&self) -> ReportDataVersion {
        match self {
            ReportData::V1(_) => ReportDataVersion::V1,
            ReportData::V2(_) => ReportDataVersion::V2,
        }
    }

    /// Generates the binary representation of report data.
    pub fn to_bytes(&self) -> [u8; REPORT_DATA_SIZE] {
        match self {
            ReportData::V1(v1) => v1.to_bytes(),
            ReportData::V2(v2) => v2.to_bytes(),
        }
    }
}

impl From<ReportDataV1> for ReportData {
    fn from(v1: ReportDataV1) -> Self {
        ReportData::V1(v1)
    }
}

impl From<ReportDataV2> for ReportData {
    fn from(v2: ReportDataV2) -> Self {
        ReportData::V2(v2)
    }
}

impl From<ReportData> for ::attestation::ReportData {
    fn from(val: ReportData) -> Self {
        ::attestation::ReportData::from(val.to_bytes())
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::report_data::ReportData;
    use rstest::rstest;
    use test_utils::attestation::{account_key, p2p_tls_key};
    #[cfg(feature = "local-verify")]
    use {
        alloc::vec::Vec, dcap_qvl::quote::Quote, test_utils::attestation::quote as quote_fixture,
    };

    const TLS_KEY: [u8; 32] = [1; 32];
    const OTHER_KEY: [u8; 32] = [2; 32];

    // Parses a real quote with `dcap-qvl`, so it is off-chain only.
    #[cfg(feature = "local-verify")]
    #[test]
    fn test_from_str_valid() {
        let valid_quote: Vec<u8> = quote_fixture().into();
        let quote = Quote::parse(&valid_quote).unwrap();

        let td_report = quote.report.as_td10().expect("Should be a TD 1.0 report");

        let p2p_tls_public_key = p2p_tls_key();
        let account_key = account_key();
        let report_data: ReportData = ReportDataV1::new(p2p_tls_public_key, account_key).into();
        assert_eq!(report_data.to_bytes(), td_report.report_data);
    }

    #[test]
    fn test_binary_version_serialization() {
        let version = ReportDataVersion::V1;
        assert_eq!(version.to_be_bytes(), [0, 1]);

        let parsed = ReportDataVersion::from_be_bytes([0, 1]).unwrap();
        assert_eq!(parsed, ReportDataVersion::V1);

        assert!(ReportDataVersion::from_be_bytes([0, 3]).is_none());
    }

    #[rstest]
    #[case::v1(ReportDataV1::new(TLS_KEY, OTHER_KEY).into(), [0, 1])]
    #[case::v2(ReportDataV2::new(TLS_KEY, OTHER_KEY).into(), [0, 2])]
    fn report_data__should_hold_its_version_and_the_hash_of_both_keys(
        #[case] report_data: ReportData,
        #[case] version: [u8; 2],
    ) {
        // When
        let bytes = report_data.to_bytes();

        // Then
        let hash: [u8; 48] = Sha3_384::digest([TLS_KEY, OTHER_KEY].concat()).into();
        let expected = [version.as_slice(), &hash, &[0; 14]].concat();
        assert_eq!(bytes.as_slice(), expected);
        assert_eq!(
            ReportDataVersion::from_be_bytes(version),
            Some(report_data.version())
        );
    }

    #[test]
    fn test_report_data_enum_structure() {
        let tls_key = p2p_tls_key();
        let account_key = account_key();
        let data = ReportData::V1(ReportDataV1::new(tls_key, account_key));

        let ReportData::V1(v1) = &data else {
            panic!("expected version 1, got {data:?}");
        };
        assert_eq!(data.version(), ReportDataVersion::V1);
        assert_eq!(v1.tls_public_key, Ed25519PublicKey(tls_key));
        assert_eq!(v1.account_public_key, Ed25519PublicKey(account_key));
    }

    #[test]
    fn test_report_data_v1_struct() {
        let tls_key = p2p_tls_key();
        let account_key = account_key();

        let v1 = ReportDataV1::new(tls_key, account_key);
        assert_eq!(v1.tls_public_key, Ed25519PublicKey(tls_key));
        assert_eq!(v1.account_public_key, Ed25519PublicKey(account_key));
    }

    #[test]
    fn test_from_bytes() {
        let tls_key = p2p_tls_key();
        let account_key = account_key();
        let report_data_v1 = ReportDataV1::new(tls_key, account_key);
        let bytes = report_data_v1.to_bytes();

        let hash = ReportDataV1::from_bytes(&bytes);

        // Expected hash = sha3_384(tls_key || account_key)
        let public_keys_hash = compute_public_keys_hash(
            report_data_v1.tls_public_key.as_ref(),
            report_data_v1.account_public_key.as_ref(),
        );

        assert_eq!(hash, public_keys_hash);

        let report_data = ReportData::V1(report_data_v1);
        assert_eq!(report_data.to_bytes(), bytes);
    }
}
