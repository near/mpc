//! Integration tests for the `tee-verifier` contract, calling its methods
//! directly with the `test-utils` fixture.

#![expect(non_snake_case)]

use mpc_attestation::attestation::{
    AcceptedAttestation, Attestation, DstackAttestation, VerifiedAttestation,
};
use mpc_attestation::report_data::{ReportData, ReportDataV1};
use near_sdk::{test_utils::VMContextBuilder, testing_env};
use rstest::rstest;
use std::time::Duration;
use tee_verifier::TeeVerifier;
use tee_verifier_interface::{
    Collateral, CollateralDates, QuoteBytes, Report, TDReport10, TcbStatus, TcbStatusWithAdvisory,
    VerificationResult, VerificationResultWithCollateralDates, VerifiedReport, VerifierError,
};
use test_utils::attestation::{
    self, AttestationFixture, DSTACK_0_5_8, DSTACK_0_6_5, DSTACK_0_6_8, VALID_ATTESTATION_TIMESTAMP,
};

fn make_quote_bytes() -> QuoteBytes {
    QuoteBytes(Vec::from(attestation::quote()))
}

fn set_timestamp_context(now: Duration) {
    let block_timestamp_ns =
        u64::try_from(now.as_nanos()).expect("timestamp in nanoseconds fits in u64");
    testing_env!(
        VMContextBuilder::new()
            .block_timestamp(block_timestamp_ns)
            .build()
    );
}

/// Sets a VM context whose block timestamp makes the fixture's collateral
/// current, so DCAP verification of the valid fixture succeeds.
fn set_valid_timestamp_context() {
    set_timestamp_context(Duration::from_secs(VALID_ATTESTATION_TIMESTAMP));
}

#[test]
fn verify_quote__should_return_verified_td10_report_for_valid_fixture() {
    // Given
    set_valid_timestamp_context();
    let contract = TeeVerifier::default();
    let quote = make_quote_bytes();
    let collateral = attestation::collateral();

    // When
    let result = contract.verify_quote(quote, collateral);

    // Then
    let expected_report = VerifiedReport {
        status: "UpToDate".to_string(),
        advisory_ids: vec![],
        report: Report::TD10(TDReport10 {
            tee_tcb_svn: hex_arr("0d010400000000000000000000000000"),
            mr_seam: hex_arr(
                "489e585f1c54bc5a02066c8c6ec21619ff0334ec6f21e07e2a35202c59183789c8057e7d97dd591bb08314b185819e72",
            ),
            mr_signer_seam: hex_arr(
                "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            seam_attributes: hex_arr("0000000000000000"),
            td_attributes: hex_arr("0000001000000000"),
            xfam: hex_arr("e702060000000000"),
            mr_td: hex_arr(
                "2a674327c50218dba880066b349b8d559d749ed68dce33fd651c184a877d084b07a9e583767a7ad5da13ed91deec2b70",
            ),
            mr_config_id: hex_arr(
                "012dc867a585e12441554ff8209a2a9e33cfcd3c53d3d31830eef2e6898d1ea9a5000000000000000000000000000000",
            ),
            mr_owner: hex_arr(
                "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            mr_owner_config: hex_arr(
                "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            rt_mr0: hex_arr(
                "e673be2f70beefb70b48a6109eed4715d7270d4683b3bf356fa25fafbf1aa76e39e9127e6e688ccda98bdab1d4d47f46",
            ),
            rt_mr1: hex_arr(
                "4c3239e73b9c939ac889c0edf769accc69e3e2ddbc20851c9bb59760f2b0607a8bf4ba33d5a9f01486fa1380130f0891",
            ),
            rt_mr2: hex_arr(
                "b21c4d93c00acdda53178417a45f3196fbd2a879802f477ad3e968b451c9201ebc5359a1825af19b43d3bec5dc5824c9",
            ),
            rt_mr3: hex_arr(
                "9676a296a719f6497d1d5410194b81576a4d7bee054ee18e56d385b132bc648e3c45abf16faa142b8f893a5b1550ded8",
            ),
            report_data: hex_arr(
                "00013892919d584bfd88fd1783afbeca83c0d232fa8b527a13514b819eacebee688671c196da6c70d7eab7c9c4632b3556540000000000000000000000000000",
            ),
        }),
        ppid: hex::decode("a42b7611aad3146d0fe359411503cb8e").unwrap(),
        qe_status: TcbStatusWithAdvisory {
            status: TcbStatus::UpToDate,
            advisory_ids: vec![],
        },
        platform_status: TcbStatusWithAdvisory {
            status: TcbStatus::UpToDate,
            advisory_ids: vec![],
        },
    };
    assert_eq!(result, VerificationResult::Verified(expected_report));
}

#[rstest]
fn verify_quote__should_verify_the_fixture_at_its_valid_timestamp(
    #[values(&DSTACK_0_5_8, &DSTACK_0_6_5, &DSTACK_0_6_8)] fixture: &AttestationFixture,
) {
    // Given
    set_timestamp_context(Duration::from_secs(fixture.valid_timestamp));
    let contract = TeeVerifier::default();

    // When
    let result =
        contract.verify_quote(QuoteBytes(Vec::from(fixture.quote())), fixture.collateral());

    // Then
    assert!(
        matches!(result, VerificationResult::Verified(_)),
        "expected Verified(_), got {result:?}"
    );
}

#[test]
fn verify_quote__should_reject_valid_fixture_when_block_time_is_past_collateral_validity() {
    // Given: block time far past the fixture collateral's validity window
    set_timestamp_context(ten_years_after_fixture());
    let contract = TeeVerifier::default();
    let quote = make_quote_bytes();
    let collateral = attestation::collateral();

    // When
    let result = contract.verify_quote(quote, collateral);

    // Then
    assert!(
        matches!(
            result,
            VerificationResult::Rejected(VerifierError::DcapVerification(_))
        ),
        "expected Rejected(DcapVerification(_)), got {result:?}"
    );
}

#[test]
fn verify_quote__should_reject_without_panicking_for_invalid_quote() {
    // Given: a structurally broken quote against otherwise-valid collateral.
    set_valid_timestamp_context();
    let contract = TeeVerifier::default();
    let collateral = attestation::collateral();

    // When
    let result = contract.verify_quote(invalid_quote(), collateral);

    // Then: a Rejected value, not a panic, and it carries a reason.
    assert!(
        matches!(
            result,
            VerificationResult::Rejected(VerifierError::DcapVerification(_))
        ),
        "expected Rejected(DcapVerification(_)), got {result:?}"
    );
}

#[test]
fn verify_quote__should_reject_valid_quote_with_mismatched_collateral() {
    // Given
    set_valid_timestamp_context();
    let contract = TeeVerifier::default();
    let quote = make_quote_bytes();

    // When
    let result = contract.verify_quote(quote, mismatched_collateral());

    // Then
    assert!(
        matches!(
            result,
            VerificationResult::Rejected(VerifierError::DcapVerification(_))
        ),
        "expected Rejected(DcapVerification(_)), got {result:?}"
    );
}

#[test]
fn verify_quote_with_collateral_dates__should_return_verify_quote_report_and_fixture_dates() {
    // Given
    set_valid_timestamp_context();
    let contract = TeeVerifier::default();
    let VerificationResult::Verified(expected_report) =
        contract.verify_quote(make_quote_bytes(), attestation::collateral())
    else {
        panic!("verify_quote must accept the valid fixture");
    };

    // When
    let result =
        contract.verify_quote_with_collateral_dates(make_quote_bytes(), attestation::collateral());

    // Then
    assert_eq!(
        result,
        VerificationResultWithCollateralDates::Verified {
            report: expected_report,
            collateral_dates: fixture_collateral_dates(),
        }
    );
}

#[rstest]
fn verify_quote_with_collateral_dates__should_give_the_same_expiry_as_verify_locally(
    #[values(&DSTACK_0_5_8, &DSTACK_0_6_5, &DSTACK_0_6_8)] fixture: &AttestationFixture,
) {
    // Given
    set_timestamp_context(Duration::from_secs(fixture.valid_timestamp));
    let contract = TeeVerifier::default();
    let (quote, collateral) = (fixture.quote(), fixture.collateral());
    let report_data = ReportData::V1(ReportDataV1::new(
        fixture.p2p_tls_key().0,
        fixture.account_key().0,
    ));
    let AcceptedAttestation {
        attestation: VerifiedAttestation::Dstack(locally_verified),
        ..
    } = Attestation::Dstack(DstackAttestation::new(
        quote.clone(),
        collateral.clone(),
        fixture.tcb_info(),
    ))
    .verify_locally(
        report_data.into(),
        fixture.valid_timestamp,
        &[fixture.image_digest()],
        &[fixture.launcher_compose_digest()],
        &[fixture.measurements],
    )
    .expect("the fixture verifies locally")
    else {
        panic!("expected a Dstack attestation");
    };

    // When
    let result =
        contract.verify_quote_with_collateral_dates(QuoteBytes(Vec::from(quote)), collateral);

    // Then
    let VerificationResultWithCollateralDates::Verified {
        collateral_dates, ..
    } = result
    else {
        panic!("expected Verified, got {result:?}");
    };
    assert_eq!(
        locally_verified.expiry_timestamp_seconds,
        collateral_dates.earliest_expiration_date
    );
}

fn fixture_collateral_dates() -> CollateralDates {
    CollateralDates {
        earliest_issue_date: 1_526_899_510,
        latest_issue_date: 1_796_949_374,
        earliest_expiration_date: 1_799_539_094,
        qe_iden_earliest_issue_date: 1_526_899_510,
        qe_iden_latest_issue_date: 1_796_947_094,
        qe_iden_earliest_expiration_date: 1_799_539_094,
    }
}

const DAY: Duration = Duration::from_hours(24);
const TEN_YEARS: Duration = Duration::from_secs(10 * 365 * DAY.as_secs());

fn ten_years_after_fixture() -> Duration {
    Duration::from_secs(VALID_ATTESTATION_TIMESTAMP) + TEN_YEARS
}

fn invalid_quote() -> QuoteBytes {
    QuoteBytes(vec![0u8; 16])
}

/// The fixture collateral with a corrupted TCB Info signature.
fn mismatched_collateral() -> Collateral {
    let mut collateral = attestation::collateral();
    collateral.tcb_info_signature[0] ^= 1;
    collateral
}

/// The fixture collateral with a PCK CRL issuer chain that is not valid base64.
fn collateral_with_unparsable_pck_crl_issuer_chain() -> Collateral {
    Collateral {
        pck_crl_issuer_chain: String::from(
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        ),
        ..attestation::collateral()
    }
}

/// The fixture collateral with a certificate that is not valid DER appended to
/// the TCB Info issuer chain.
fn collateral_with_garbage_certificate_in_tcb_info_issuer_chain() -> Collateral {
    let mut collateral = attestation::collateral();
    collateral
        .tcb_info_issuer_chain
        .push_str("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    collateral
}

#[rstest]
#[case::expired_collateral(
    ten_years_after_fixture(),
    make_quote_bytes(),
    attestation::collateral()
)]
#[case::invalid_quote(
    Duration::from_secs(VALID_ATTESTATION_TIMESTAMP),
    invalid_quote(),
    attestation::collateral()
)]
#[case::mismatched_collateral(
    Duration::from_secs(VALID_ATTESTATION_TIMESTAMP),
    make_quote_bytes(),
    mismatched_collateral()
)]
fn verify_quote_with_collateral_dates__should_reject_with_the_same_error_as_verify_quote(
    #[case] now: Duration,
    #[case] quote: QuoteBytes,
    #[case] collateral: Collateral,
) {
    // Given
    set_timestamp_context(now);
    let contract = TeeVerifier::default();
    let VerificationResult::Rejected(expected_error) =
        contract.verify_quote(quote.clone(), collateral.clone())
    else {
        panic!("verify_quote must reject this input");
    };

    // When
    let result = contract.verify_quote_with_collateral_dates(quote, collateral);

    // Then
    assert_eq!(
        result,
        VerificationResultWithCollateralDates::Rejected(expected_error)
    );
}

#[rstest]
#[case::unparsable_pck_crl_issuer_chain(collateral_with_unparsable_pck_crl_issuer_chain())]
#[case::garbage_certificate_in_tcb_info_issuer_chain(
    collateral_with_garbage_certificate_in_tcb_info_issuer_chain()
)]
fn verify_quote_with_collateral_dates__should_ignore_unverified_certificates(
    #[case] collateral: Collateral,
) {
    // Given
    set_valid_timestamp_context();
    let contract = TeeVerifier::default();
    let VerificationResult::Verified(expected_report) =
        contract.verify_quote(make_quote_bytes(), collateral.clone())
    else {
        panic!("verify_quote must accept this collateral");
    };

    // When
    let result = contract.verify_quote_with_collateral_dates(make_quote_bytes(), collateral);

    // Then
    assert_eq!(
        result,
        VerificationResultWithCollateralDates::Verified {
            report: expected_report,
            collateral_dates: fixture_collateral_dates(),
        }
    );
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("correct length")
}

/// The localnet guide (`docs/development/localnet/localnet.md`) calls `verify_quote` from the
/// command line. Its arguments are binary (borsh), so they are read from a committed
/// file.
///
/// This test keeps that file, `verify_quote_args.borsh`, correct: it rebuilds the
/// bytes `verify_quote(quote, collateral)` expects (both args, concatenated) and
/// checks they match the file. It fails if the `quote`/`collateral` fixtures change;
/// regenerate with:
///
///   UPDATE_FIXTURES=1 cargo test -p tee-verifier --test verify_quote verify_quote_args_fixture
#[test]
fn verify_quote_args_fixture__should_match_committed_file() {
    let mut expected = borsh::to_vec(&make_quote_bytes()).unwrap();
    expected.extend(borsh::to_vec(&attestation::collateral()).unwrap());
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/verify_quote_args.borsh"
    );
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(path, &expected).unwrap();
    }
    let committed = std::fs::read(path).unwrap();
    assert_eq!(
        expected, committed,
        "verify_quote_args.borsh is stale; regenerate with UPDATE_FIXTURES=1"
    );
}
