//! Evidence that approved code in a CVM is at the other end of a TLS connection.
//!
//! Each node process has a [`BootKey`] and an attestation over [`ReportDataV2`], which binds that
//! key to the node's TLS key. On every connection, each end signs its role and the
//! [`ExporterValue`] of the TLS session with its boot key, and sends the signature with the
//! attestation as [`ConnectionEvidence`].

use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};
use ed25519_dalek::{SIGNATURE_LENGTH, Signature, Signer as _, SigningKey, VerifyingKey};
use mpc_primitives::hash::{LauncherDockerComposeHash, NodeImageHash};
use rand_core::CryptoRng;
use zeroize::ZeroizeOnDrop;

use crate::{
    attestation::{
        Attestation, ExpectedMeasurements, UnixSeconds, VerificationError, VerifiedAttestation,
    },
    report_data::{Ed25519PublicKey, ReportData, ReportDataV2},
};

/// Label under which both ends export the [`ExporterValue`]. TLS leaves labels with this prefix to
/// private use ([RFC 5705 section 4](https://www.rfc-editor.org/rfc/rfc5705#section-4)).
pub const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-near-mpc-connection-evidence";

/// Starts everything that a boot key signs, so that its signatures mean nothing elsewhere.
const SIGNATURE_LABEL: &[u8] = b"near-mpc-connection-evidence-v1";

/// What one end of a connection sends to show that approved code in a CVM is at that end.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct ConnectionEvidence {
    attestation: Attestation,
    boot_public_key: Ed25519PublicKey,
    signature: [u8; SIGNATURE_LENGTH],
}

impl ConnectionEvidence {
    /// The [`Attestation`] has to be over [`ReportDataV2`] with the public key of this [`BootKey`].
    pub fn new(
        attestation: Attestation,
        boot_key: &BootKey,
        role: ConnectionRole,
        exporter_value: &ExporterValue,
    ) -> Self {
        Self {
            attestation,
            boot_public_key: boot_key.public_key(),
            signature: boot_key
                .0
                .sign(&signed_message(role, exporter_value))
                .to_bytes(),
        }
    }

    /// Checks the evidence of a peer, given its [`ConnectionRole`] and the key that it presented in
    /// the TLS handshake.
    pub fn verify(
        &self,
        peer_tls_public_key: Ed25519PublicKey,
        peer_role: ConnectionRole,
        exporter_value: &ExporterValue,
        tee_authority: TeeAuthorityKind,
        allowlists: &AllowlistsAtBlock,
    ) -> Result<VerifiedAttestation, EvidenceError> {
        if let (TeeAuthorityKind::Dstack, Attestation::Mock(_)) = (tee_authority, &self.attestation)
        {
            return Err(EvidenceError::MockUnderDstack);
        }

        let verified = allowlists.verify(
            &self.attestation,
            self.expected_report_data(peer_tls_public_key),
        )?;

        VerifyingKey::from_bytes(&self.boot_public_key)
            .and_then(|boot_public_key| {
                boot_public_key.verify_strict(
                    &signed_message(peer_role, exporter_value),
                    &Signature::from_bytes(&self.signature),
                )
            })
            .map_err(|_| EvidenceError::InvalidSignature)?;

        Ok(verified)
    }

    fn expected_report_data(&self, tls_public_key: Ed25519PublicKey) -> ReportData {
        ReportDataV2::new(tls_public_key, self.boot_public_key).into()
    }
}

/// Key pair of one node process. It signs nothing but [`ConnectionEvidence`] and can't be read or
/// stored, so that its signature shows that the process whose quote binds it is at one end of a
/// connection.
#[derive(ZeroizeOnDrop)]
pub struct BootKey(SigningKey);

impl BootKey {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(SigningKey::generate(rng))
    }

    pub fn public_key(&self) -> Ed25519PublicKey {
        self.0.verifying_key().to_bytes().into()
    }
}

/// Which end of a connection a node is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionRole {
    Dialer,
    Listener,
}

/// Value that the two ends of one TLS connection derive from its secrets
/// ([RFC 8446 section 7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)). No other
/// connection has the same one.
#[derive(derive_more::From)]
pub struct ExporterValue([u8; 32]);

/// Where a node gets its attestations from, which also decides what it accepts from its peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeeAuthorityKind {
    /// A CVM, where only TDX evidence counts.
    Dstack,
    /// Tests and localnet, where mock evidence passes too.
    Local,
}

/// What the contract allowed at one final block. Evidence is judged at the time of that block,
/// never by the clock of the CVM, which its host can set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowlistsAtBlock {
    pub block_time: UnixSeconds,
    pub node_image_hashes: Vec<NodeImageHash>,
    pub launcher_compose_hashes: Vec<LauncherDockerComposeHash>,
    pub os_measurements: Vec<ExpectedMeasurements>,
}

impl AllowlistsAtBlock {
    /// Runs [`Attestation::verify_locally`] with these allowlists at the time of their block.
    pub fn verify(
        &self,
        attestation: &Attestation,
        expected_report_data: ReportData,
    ) -> Result<VerifiedAttestation, VerificationError> {
        attestation
            .verify_locally(
                expected_report_data.into(),
                self.block_time.0,
                &self.node_image_hashes,
                &self.launcher_compose_hashes,
                &self.os_measurements,
            )
            .map(|accepted| accepted.attestation)
    }
}

/// The check that evidence failed. It leaves out the offending value, because the peer chose it
/// and it must not reach logs or metric labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    #[error("mock evidence does not count under dstack")]
    MockUnderDstack,
    #[error("the quote or its collateral is invalid or expired")]
    InvalidQuote,
    #[error("the platform is not up to date")]
    PlatformOutOfDate,
    #[error("the quote does not bind the peer's TLS key and boot key")]
    WrongReportData,
    #[error("the evidence does not show code that the contract allows")]
    CodeNotAllowed,
    #[error("the boot key did not sign this connection")]
    InvalidSignature,
}

impl From<VerificationError> for EvidenceError {
    fn from(error: VerificationError) -> Self {
        match error {
            VerificationError::DcapVerification(_)
            | VerificationError::ReportNotTd10
            | VerificationError::ExpiredCertificate { .. } => Self::InvalidQuote,
            VerificationError::TcbStatusNotUpToDate { .. } => Self::PlatformOutOfDate,
            VerificationError::WrongHash {
                name: "report_data",
                ..
            } => Self::WrongReportData,
            _ => Self::CodeNotAllowed,
        }
    }
}

fn signed_message(signer: ConnectionRole, exporter_value: &ExporterValue) -> Vec<u8> {
    let signer = match signer {
        ConnectionRole::Dialer => 0,
        ConnectionRole::Listener => 1,
    };
    [SIGNATURE_LABEL, &[signer], &exporter_value.0].concat()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{
        attestation::{
            DstackVerify as _, MOCK_EXPIRATION_DURATION_SECONDS, MockAttestation,
            ValidatedDstackAttestation,
        },
        report_data::ReportDataV1,
    };
    use alloc::{format, string::ToString as _, vec};
    use core::iter;
    use rstest::rstest;
    use serde_json::Value;
    use sha3::{Digest as _, Sha3_256};
    use tee_verifier_interface::{Report, VerifiedReport};
    use test_utils::attestation::{DSTACK_0_6_8, LATEST};

    const TLS_KEY: [u8; 32] = [1; 32];
    const OTHER_TLS_KEY: [u8; 32] = [2; 32];
    const EXPORTER_VALUE: [u8; 32] = [3; 32];
    const OTHER_EXPORTER_VALUE: [u8; 32] = [4; 32];
    const DIALER: u8 = 0;
    const LISTENER: u8 = 1;

    #[rstest]
    fn verify__should_accept_mock_evidence_under_the_local_authority(
        #[values(ConnectionRole::Dialer, ConnectionRole::Listener)] role: ConnectionRole,
    ) {
        // Given
        let evidence = evidence(Attestation::Mock(MockAttestation::Valid), role);
        let allowlists = allowlists();

        // When
        let result = evidence.verify(
            TLS_KEY.into(),
            role,
            &EXPORTER_VALUE.into(),
            TeeAuthorityKind::Local,
            &allowlists,
        );

        // Then
        let expiry = allowlists.block_time.0 + MOCK_EXPIRATION_DURATION_SECONDS;
        assert_eq!(
            result,
            Ok(VerifiedAttestation::Mock(
                MockAttestation::Valid.with_expiry_capped_at(expiry)
            ))
        );
    }

    #[rstest]
    #[case::valid_under_dstack(
        MockAttestation::Valid,
        TeeAuthorityKind::Dstack,
        EvidenceError::MockUnderDstack
    )]
    #[case::invalid_under_the_local_authority(
        MockAttestation::Invalid,
        TeeAuthorityKind::Local,
        EvidenceError::CodeNotAllowed
    )]
    fn verify__should_reject_mock_evidence(
        #[case] attestation: MockAttestation,
        #[case] tee_authority: TeeAuthorityKind,
        #[case] expected: EvidenceError,
    ) {
        // Given
        let evidence = evidence(Attestation::Mock(attestation), ConnectionRole::Dialer);

        // When
        let result = evidence.verify(
            TLS_KEY.into(),
            ConnectionRole::Dialer,
            &EXPORTER_VALUE.into(),
            tee_authority,
            &allowlists(),
        );

        // Then
        assert_eq!(result, Err(expected));
    }

    #[rstest]
    #[case::this_connection(boot_key(), SIGNATURE_LABEL, DIALER, EXPORTER_VALUE, Ok(()))]
    #[case::other_boot_key(
        other_boot_key(),
        SIGNATURE_LABEL,
        DIALER,
        EXPORTER_VALUE,
        Err(EvidenceError::InvalidSignature)
    )]
    #[case::other_label(
        boot_key(),
        b"near-mpc-connection-evidence-v2",
        DIALER,
        EXPORTER_VALUE,
        Err(EvidenceError::InvalidSignature)
    )]
    #[case::other_role(
        boot_key(),
        SIGNATURE_LABEL,
        LISTENER,
        EXPORTER_VALUE,
        Err(EvidenceError::InvalidSignature)
    )]
    #[case::other_connection(
        boot_key(),
        SIGNATURE_LABEL,
        DIALER,
        OTHER_EXPORTER_VALUE,
        Err(EvidenceError::InvalidSignature)
    )]
    fn verify__should_accept_only_a_signature_over_this_connection(
        #[case] signing_key: BootKey,
        #[case] label: &[u8],
        #[case] signer: u8,
        #[case] signed_exporter_value: [u8; 32],
        #[case] expected: Result<(), EvidenceError>,
    ) {
        // Given
        let message = [label, &[signer], &signed_exporter_value].concat();
        let evidence = ConnectionEvidence {
            attestation: Attestation::Mock(MockAttestation::Valid),
            boot_public_key: boot_key().public_key(),
            signature: signing_key.0.sign(&message).to_bytes(),
        };

        // When
        let result = evidence.verify(
            TLS_KEY.into(),
            ConnectionRole::Dialer,
            &EXPORTER_VALUE.into(),
            TeeAuthorityKind::Local,
            &allowlists(),
        );

        // Then
        assert_eq!(result.map(|_| ()), expected);
    }

    #[rstest]
    #[case::version_1_report_data(allowlists(), EvidenceError::WrongReportData)]
    #[case::expired_collateral(
        AllowlistsAtBlock {
            block_time: UnixSeconds(LATEST.collateral_dates().earliest_expiration_date + 1),
            ..allowlists()
        },
        EvidenceError::InvalidQuote,
    )]
    fn verify__should_reject_tdx_evidence(
        #[case] allowlists: AllowlistsAtBlock,
        #[case] expected: EvidenceError,
        #[values(TeeAuthorityKind::Dstack, TeeAuthorityKind::Local)]
        tee_authority: TeeAuthorityKind,
    ) {
        // Given
        let evidence = ConnectionEvidence {
            boot_public_key: LATEST.account_key().into(),
            ..evidence(
                Attestation::Dstack(LATEST.dstack_attestation_inner()),
                ConnectionRole::Dialer,
            )
        };

        // When
        let result = evidence.verify(
            LATEST.p2p_tls_key().into(),
            ConnectionRole::Dialer,
            &EXPORTER_VALUE.into(),
            tee_authority,
            &allowlists,
        );

        // Then
        assert_eq!(result, Err(expected));
    }

    // TODO(#5160): call `verify` once there is a quote over version 2 report data from a CVM
    #[rstest]
    #[case::this_peer(
        report_over(v2(TLS_KEY, boot_key())),
        allowlists(),
        Ok(accepted_fixture())
    )]
    #[case::other_tls_key(
        report_over(v2(OTHER_TLS_KEY, boot_key())),
        allowlists(),
        Err(EvidenceError::WrongReportData)
    )]
    #[case::other_boot_key(
        report_over(v2(TLS_KEY, other_boot_key())),
        allowlists(),
        Err(EvidenceError::WrongReportData)
    )]
    #[case::version_1_report_data(
        report_over(ReportDataV1::new(TLS_KEY, boot_key().public_key()).into()),
        allowlists(),
        Err(EvidenceError::WrongReportData)
    )]
    #[case::platform_out_of_date(
        VerifiedReport {
            status: "OutOfDate".to_string(),
            ..report_over(v2(TLS_KEY, boot_key()))
        },
        allowlists(),
        Err(EvidenceError::PlatformOutOfDate)
    )]
    #[case::other_node_image(
        report_over(v2(TLS_KEY, boot_key())),
        AllowlistsAtBlock { node_image_hashes: vec![[0; 32].into()], ..allowlists() },
        Err(EvidenceError::CodeNotAllowed)
    )]
    #[case::other_launcher_compose(
        report_over(v2(TLS_KEY, boot_key())),
        AllowlistsAtBlock { launcher_compose_hashes: vec![[0; 32].into()], ..allowlists() },
        Err(EvidenceError::CodeNotAllowed)
    )]
    #[case::other_os(
        report_over(v2(TLS_KEY, boot_key())),
        AllowlistsAtBlock {
            os_measurements: vec![ExpectedMeasurements {
                key_provider_event_digest: [0; 48],
                ..LATEST.measurements
            }],
            ..allowlists()
        },
        Err(EvidenceError::CodeNotAllowed)
    )]
    fn tdx_evidence__should_pass_only_for_allowed_code_with_both_keys_of_the_peer(
        #[case] report: VerifiedReport,
        #[case] allowlists: AllowlistsAtBlock,
        #[case] expected: Result<VerifiedAttestation, EvidenceError>,
    ) {
        // Given
        let evidence = evidence(
            Attestation::Dstack(LATEST.dstack_attestation_inner()),
            ConnectionRole::Dialer,
        );

        // When
        let result = LATEST.tcb_info().verify(
            &report,
            &LATEST.collateral_dates(),
            evidence.expected_report_data(TLS_KEY.into()).into(),
            &allowlists.node_image_hashes,
            &allowlists.launcher_compose_hashes,
            &allowlists.os_measurements,
        );

        // Then
        assert_eq!(
            result
                .map(|accepted| accepted.attestation)
                .map_err(EvidenceError::from),
            expected
        );
    }

    #[test]
    fn verify__should_reject_mock_evidence_with_any_bit_flipped() {
        // Given
        let evidence = evidence(
            Attestation::Mock(MockAttestation::Valid),
            ConnectionRole::Dialer,
        );
        let allowlists = allowlists();

        // When
        let accepted = with_one_bit_flipped(&evidence, 1)
            .filter(|evidence| {
                evidence
                    .verify(
                        TLS_KEY.into(),
                        ConnectionRole::Dialer,
                        &EXPORTER_VALUE.into(),
                        TeeAuthorityKind::Local,
                        &allowlists,
                    )
                    .is_ok()
            })
            .count();

        // Then
        assert_eq!(accepted, 0);
    }

    /// Expects the version 1 report data that the quote is over, to reach the checks behind it.
    #[rstest]
    #[case::one_bit_flipped(
        with_one_bit_flipped(
            &evidence(
                Attestation::Dstack(LATEST.dstack_attestation_inner()),
                ConnectionRole::Dialer,
            ),
            101,
        )
        .map(|evidence| evidence.attestation)
        .collect()
    )]
    #[case::one_field_cut_short(with_one_field_cut_short())]
    fn allowlists_at_block__should_not_accept_anything_else_after_a_change(
        #[case] changed: Vec<Attestation>,
    ) {
        // Given
        let unchanged = Attestation::Dstack(LATEST.dstack_attestation_inner());
        let report_data: ReportData =
            ReportDataV1::new(LATEST.p2p_tls_key(), LATEST.account_key()).into();
        let allowlists = allowlists();

        // When
        let mut accepted: Vec<_> = iter::once(&unchanged)
            .chain(&changed)
            .filter_map(|attestation| allowlists.verify(attestation, report_data.clone()).ok())
            .collect();
        accepted.dedup();

        // Then
        assert_eq!(accepted, vec![accepted_fixture()]);
    }

    #[test]
    fn connection_evidence__should_keep_its_encoding() {
        // Given
        let attestations = [
            Attestation::Mock(MockAttestation::Valid),
            Attestation::Dstack(DSTACK_0_6_8.dstack_attestation_inner()),
        ];

        // When
        let hashes = attestations.map(|attestation| {
            let evidence = evidence(attestation, ConnectionRole::Dialer);
            hex::encode(Sha3_256::digest(borsh::to_vec(&evidence).unwrap()))
        });

        // Then
        insta::assert_snapshot!(hashes.join("\n"), @"
        9c1c55b7cdbfec9c1a37b1513b3842977b3f7d6accf2e75e6b4fa0f65acb17e7
        9223cdf335d0d665036d60c4593dd92c04c4ac685659b1c3f4736e84d48c8c56
        ");
    }

    fn evidence(attestation: Attestation, role: ConnectionRole) -> ConnectionEvidence {
        ConnectionEvidence::new(attestation, &boot_key(), role, &EXPORTER_VALUE.into())
    }

    fn boot_key() -> BootKey {
        BootKey(SigningKey::from_bytes(&[5; 32]))
    }

    fn other_boot_key() -> BootKey {
        BootKey(SigningKey::from_bytes(&[6; 32]))
    }

    fn v2(tls_key: [u8; 32], boot_key: BootKey) -> ReportData {
        ReportDataV2::new(tls_key, boot_key.public_key()).into()
    }

    fn report_over(report_data: ReportData) -> VerifiedReport {
        let mut report = LATEST.verified_report();
        if let Report::TD10(td_report) = &mut report.report {
            td_report.report_data = report_data.to_bytes();
        }
        report
    }

    fn allowlists() -> AllowlistsAtBlock {
        AllowlistsAtBlock {
            block_time: UnixSeconds(LATEST.valid_timestamp),
            node_image_hashes: vec![LATEST.image_digest()],
            launcher_compose_hashes: vec![LATEST.launcher_compose_digest()],
            os_measurements: vec![LATEST.measurements],
        }
    }

    fn accepted_fixture() -> VerifiedAttestation {
        VerifiedAttestation::Dstack(ValidatedDstackAttestation {
            mpc_image_hash: LATEST.image_digest(),
            launcher_compose_hash: LATEST.launcher_compose_digest(),
            expiry_timestamp_seconds: LATEST.collateral_dates().earliest_expiration_date,
            measurements: LATEST.measurements,
        })
    }

    /// Flips bits of the encoding in turn, evenly spaced, and returns what still decodes.
    fn with_one_bit_flipped(
        evidence: &ConnectionEvidence,
        step: usize,
    ) -> impl Iterator<Item = ConnectionEvidence> {
        let encoded = borsh::to_vec(evidence).unwrap();
        (0..encoded.len() * 8).step_by(step).filter_map(move |bit| {
            let mut bytes = encoded.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            ConnectionEvidence::try_from_slice(&bytes).ok()
        })
    }

    /// Cuts each part of the latest attestation that can have any length short in turn.
    fn with_one_field_cut_short() -> Vec<Attestation> {
        let encoded = serde_json::to_value(LATEST.dstack_attestation_inner()).unwrap();
        let collateral = encoded["collateral"].as_object().unwrap();
        ["/quote", "/tcb_info/app_compose", "/tcb_info/event_log"]
            .map(|field| field.to_string())
            .into_iter()
            .chain(collateral.keys().map(|name| format!("/collateral/{name}")))
            .flat_map(|field| {
                (0..100)
                    .step_by(7)
                    .map(move |percent| (field.clone(), percent))
            })
            .map(|(field, percent)| {
                let mut cut = encoded.clone();
                match cut.pointer_mut(&field).unwrap() {
                    Value::String(text) => text.truncate(text.len() * percent / 100),
                    Value::Array(items) => items.truncate(items.len() * percent / 100),
                    other => panic!("{other} has no length"),
                }
                Attestation::Dstack(serde_json::from_value(cut).unwrap())
            })
            .collect()
    }
}
