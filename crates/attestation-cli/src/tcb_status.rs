//! Where a node's platform stands against Intel's TCB requirements.
//!
//! Every verdict comes from [`dcap_qvl`], the same verification the contract
//! runs; this module only chooses which collateral it runs against.

use std::ops::Range;
use std::time::Duration;

use anyhow::{Context as _, bail};
use attestation::attestation::DstackAttestation;
use dcap_qvl::{
    QuoteCollateralV3, SvnShortfall, TcbStatus,
    collateral::{CollateralClient, INTEL_PCS_URL, TcbEvaluationDataSet},
    policy::{PckIdentity, QuoteClaims, QuotePolicy},
    quote::{Quote, TDReport10},
    tcb_info::TcbInfo,
    verify::QuoteVerifier,
};
use mpc_attestation::{attestation::Attestation, dcap_conversions};
use node_types::http_server::StaticWebData;

/// Timeout around a whole collateral fetch, which makes several requests.
const PCS_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Report {
    /// Parsed from the quote itself, so the platform's own numbers survive even
    /// when no collateral verifies.
    pub td_report: TDReport10,
    /// What the node's own boot-time collateral says, which can lag by days.
    pub served: TcbVerdict,
    /// Verdicts against collateral fetched from Intel just now: only the set
    /// asked for, if one was; otherwise `standard`, what the contract decides
    /// today, then every set Intel publishes between it and `early`, then
    /// `early`, the newest set.
    pub intel: Vec<IntelVerdict>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct IntelVerdict {
    /// The set the collateral was fetched for.
    pub set: TcbEvaluationDataSet,
    pub verdict: TcbVerdict,
}

#[expect(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum TcbVerdict {
    /// DCAP's verdict and the TCB info it was reached against. The platform's
    /// own SVNs are in [`QuoteClaims`], under `platform.pck` and `report`.
    Verified {
        tcb_info: TcbInfo,
        claims: QuoteClaims,
        /// Empty in three cases: the platform clears an accepted level, Intel
        /// accepts no level at all, or every SVN clears one and the module
        /// identity's advisories carry the status down. Only the first is
        /// `UpToDate`; the other two print a line saying nothing can be raised.
        shortfalls: Vec<SvnShortfall>,
    },
    /// No status at all. Usually expired collateral in a long-running node's
    /// boot-time snapshot.
    Rejected(String),
}

impl TcbVerdict {
    pub fn is_up_to_date(&self) -> bool {
        matches!(self, Self::Verified { claims, .. } if claims.tcb.status == TcbStatus::UpToDate)
    }

    fn status_and_set(&self) -> Option<(TcbStatus, u32)> {
        match self {
            Self::Verified {
                tcb_info, claims, ..
            } => Some((claims.tcb.status, tcb_info.tcb_evaluation_data_number)),
            Self::Rejected(_) => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct UpcomingDemotion {
    pub cleared: u32,
    pub demoted: u32,
}

impl Report {
    /// Whether the set the exit code follows reads `UpToDate`: `requested`, as
    /// passed to [`run`], or else `standard`. `false` when no row holds that set.
    pub fn is_up_to_date_against(&self, requested: Option<TcbEvaluationDataSet>) -> bool {
        let deciding = requested.unwrap_or(TcbEvaluationDataSet::Standard);
        self.intel
            .iter()
            .find(|row| row.set == deciding)
            .is_some_and(|row| row.verdict.is_up_to_date())
    }

    /// The TCB recovery sets only when the platform clears the `standard` set
    /// but not one that Intel publishes ahead of it and has yet to promote,
    /// naming the lowest such set. `None` in all other cases.
    pub fn upcoming_demotion(&self) -> Option<UpcomingDemotion> {
        let (TcbStatus::UpToDate, cleared) = self
            .intel
            .iter()
            .find(|row| row.set == TcbEvaluationDataSet::Standard)?
            .verdict
            .status_and_set()?
        else {
            return None;
        };
        let demoted = self
            .intel
            .iter()
            .filter_map(|row| row.verdict.status_and_set())
            .filter(|&(status, set)| status != TcbStatus::UpToDate && set > cleared)
            .map(|(_, set)| set)
            .min()?;
        Some(UpcomingDemotion { cleared, demoted })
    }
}

/// `as_of` overrides the evaluation timestamp for collateral validity windows.
/// Intel serves only current collateral, so it makes the served row readable for
/// a saved quote whose snapshot has expired, and leaves the Intel rows
/// present-day verdicts evaluated at a past instant.
pub async fn run(
    static_data: &StaticWebData,
    as_of: Option<u64>,
    requested: Option<TcbEvaluationDataSet>,
) -> anyhow::Result<Report> {
    let dstack = dstack_attestation(static_data)?;
    let quote = &dstack.quote.0;
    // A property of the quote, so it decides every row at once rather than
    // failing one of them.
    let report = *Quote::parse(quote)
        .context("parsing the node's quote")?
        .report
        .as_td10()
        .context("the node's quote does not carry a TDX report")?;
    let now = match as_of {
        Some(timestamp) => timestamp,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock is before the UNIX epoch")?
            .as_secs(),
    };

    let served = dcap_conversions::collateral_into_dcap(dstack.collateral.clone());
    // An unreachable PCS must not cost the operator the served row, which needs
    // no network at all.
    let intel = intel_verdicts(requested, async |set| {
        match fetch_from_intel(quote, set).await {
            Ok(collateral) => evaluate(quote, &report, &collateral, now),
            Err(err) => TcbVerdict::Rejected(format!("{err:#}")),
        }
    })
    .await;

    Ok(Report {
        td_report: report,
        served: evaluate(quote, &report, &served, now),
        intel,
    })
}

/// Intel's verdicts in the order [`Report::intel`] lists them, `verdict_for`
/// judging the quote against one set.
async fn intel_verdicts(
    requested: Option<TcbEvaluationDataSet>,
    verdict_for: impl AsyncFn(TcbEvaluationDataSet) -> TcbVerdict,
) -> Vec<IntelVerdict> {
    let row = async |set| IntelVerdict {
        set,
        verdict: verdict_for(set).await,
    };
    match requested {
        Some(set) => vec![row(set).await],
        None => {
            // One set at a time rather than joined: each fetch already makes
            // several requests to Intel's PCS, and with only a few sets, joining
            // would save little for the extra load and risk of being throttled.
            let standard = row(TcbEvaluationDataSet::Standard).await;
            let early = row(TcbEvaluationDataSet::Early).await;
            let between = sets_between(&standard.verdict, &early.verdict);
            let mut intel = vec![standard];
            for number in between {
                intel.push(row(TcbEvaluationDataSet::Number(number)).await);
            }
            intel.push(early);
            intel
        }
    }
}

/// The sets Intel publishes between `standard` and `early`. `early` is the
/// newest set, not necessarily the next one Intel promotes, so a set between
/// the two can demote the platform sooner, and only a fetch by number reaches
/// it. Empty unless both verdicts name their set.
fn sets_between(standard: &TcbVerdict, early: &TcbVerdict) -> Range<u32> {
    match (standard.status_and_set(), early.status_and_set()) {
        (Some((_, standard)), Some((_, early))) => standard.saturating_add(1)..early,
        _ => Range::default(),
    }
}

async fn fetch_from_intel(
    quote: &[u8],
    evaluation_data_set: TcbEvaluationDataSet,
) -> anyhow::Result<QuoteCollateralV3> {
    let client = CollateralClient::with_default_http(INTEL_PCS_URL)
        .context("building the Intel PCS client")?
        .with_evaluation_data_set(evaluation_data_set);
    tokio::time::timeout(PCS_TIMEOUT, client.fetch(quote))
        .await
        .with_context(|| format!("Intel's PCS did not respond within {PCS_TIMEOUT:?}"))?
        .context("fetching collateral from Intel's PCS")
}

/// Every failure mode is per-collateral, so each becomes a [`TcbVerdict::Rejected`]
/// row rather than aborting the other one.
fn evaluate(
    quote: &[u8],
    report: &TDReport10,
    collateral: &QuoteCollateralV3,
    now: u64,
) -> TcbVerdict {
    let claims = match QuoteVerifier::new_prod().verify_with_policy(
        quote,
        collateral,
        now,
        &QuotePolicy::claims_only(now),
    ) {
        Ok(claims) => claims,
        Err(err) => return TcbVerdict::Rejected(err.to_string()),
    };
    let tcb_info = match parse_tcb_info(collateral) {
        Ok(tcb_info) => tcb_info,
        Err(err) => return TcbVerdict::Rejected(err.to_string()),
    };

    // An `UpToDate` platform clears an accepted level, so nothing falls short,
    // and a malformed level DCAP never reached must not overturn its verdict.
    let shortfalls = if claims.tcb.status == TcbStatus::UpToDate {
        Vec::new()
    } else {
        match shortfalls(&tcb_info, &claims.platform.pck, report) {
            Ok(shortfalls) => shortfalls,
            Err(err) => return TcbVerdict::Rejected(err.to_string()),
        }
    };
    TcbVerdict::Verified {
        tcb_info,
        claims,
        shortfalls,
    }
}

/// Every SVN that keeps the platform off Intel's nearest accepted TCB level.
///
/// Explanatory only: the status already says whether the platform clears the
/// bar, this says by how much it misses. Fails on TCB info with no identity for
/// the quote's module, or with an accepted level whose component counts differ
/// from the platform's. Intel's QVL rejects the latter at parse time, but
/// `dcap-qvl` only checks the levels it reaches before a match.
fn shortfalls(
    tcb_info: &TcbInfo,
    pck: &PckIdentity,
    report: &TDReport10,
) -> anyhow::Result<Vec<SvnShortfall>> {
    let tee_tcb_svn = &report.tee_tcb_svn;
    let module = tcb_info
        .tdx_module_identity(tee_tcb_svn)?
        .and_then(|identity| {
            identity
                .tcb_levels
                .iter()
                .filter(|level| level.tcb_status == TcbStatus::UpToDate)
                .min_by_key(|level| level.tcb.isvsvn)?
                .shortfall(tee_tcb_svn)
        });

    // Matching is conjunctive per level: a platform is `UpToDate` only once some
    // single level is cleared on every axis. Reporting the deficit against the
    // nearest level gives a set that is actionable, where a per-axis minimum
    // across levels could describe a level that does not exist.
    let platform = tcb_info
        .tcb_levels
        .iter()
        .filter(|level| level.tcb_status == TcbStatus::UpToDate)
        .map(|level| level.shortfalls(&pck.cpu_svn, pck.pce_svn, Some(tee_tcb_svn)))
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .min_by_key(|short| {
            (
                short.len(),
                short
                    .iter()
                    .map(|s| u32::from(s.needs.saturating_sub(s.have)))
                    .sum::<u32>(),
            )
        })
        .unwrap_or_default();

    Ok(module.into_iter().chain(platform).collect())
}

/// The TDX module a quote reports, read out of the first two `tee_tcb_svn`
/// bytes: byte 1 selects which of Intel's `tdxModuleIdentities` entries the
/// module is judged under, spelled `TDX_<byte in hex>`, and byte 0 is that
/// module's ISV SVN. A zero selector means the quote names no identity, and
/// Intel's base `tdxModule` entry applies instead.
///
/// Mirrors the naming rule of [`TcbInfo::tdx_module_identity`], which resolves
/// the identity against TCB info. This reads it off the quote alone, so the
/// module is named even when no collateral verifies.
pub fn tdx_module(tee_tcb_svn: &[u8; 16]) -> (Option<String>, u8) {
    let [isv_svn, selector, ..] = *tee_tcb_svn;
    (
        (selector != 0).then(|| format!("TDX_{selector:02X}")),
        isv_svn,
    )
}

fn dstack_attestation(static_data: &StaticWebData) -> anyhow::Result<&DstackAttestation> {
    match &static_data.tee_participant_info {
        Some(Attestation::Dstack(dstack)) => Ok(dstack),
        Some(Attestation::Mock(_)) => {
            bail!("the node serves a Mock attestation, which carries no TCB status")
        }
        None => bail!("the node serves no attestation, so it is not running in a TEE"),
    }
}

fn parse_tcb_info(collateral: &QuoteCollateralV3) -> anyhow::Result<TcbInfo> {
    serde_json::from_str(&collateral.tcb_info).context("parsing the collateral's TCB info")
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use dcap_qvl::SvnComponent;
    use rstest::rstest;
    use std::assert_matches;
    use test_utils::attestation::{TEST_PUBLIC_DATA_STRING, VALID_ATTESTATION_TIMESTAMP};

    const STANDARD_SET: u32 = 20;
    const BETWEEN_SET: u32 = 21;
    const EARLY_SET: u32 = 22;

    fn td_report(quote: &[u8]) -> TDReport10 {
        *Quote::parse(quote)
            .expect("fixture quote parses")
            .report
            .as_td10()
            .expect("fixture is a TDX quote")
    }

    fn served() -> (Vec<u8>, QuoteCollateralV3) {
        let static_data: StaticWebData =
            serde_json::from_str(TEST_PUBLIC_DATA_STRING).expect("fixture is valid StaticWebData");
        let dstack =
            dstack_attestation(&static_data).expect("fixture carries a Dstack attestation");
        (
            dstack.quote.0.clone(),
            dcap_conversions::collateral_into_dcap(dstack.collateral.clone()),
        )
    }

    fn fixture_claims() -> QuoteClaims {
        let (quote, collateral) = served();
        match evaluate(
            &quote,
            &td_report(&quote),
            &collateral,
            VALID_ATTESTATION_TIMESTAMP,
        ) {
            TcbVerdict::Verified { claims, .. } => claims,
            TcbVerdict::Rejected(reason) => {
                panic!("the fixture collateral should verify: {reason}")
            }
        }
    }

    /// Demands one more than the fixture platform reports, on every axis.
    fn demanding_tcb_info(pck: &PckIdentity, report: &TDReport10) -> TcbInfo {
        let mut tcb_info = parse_tcb_info(&served().1).expect("fixture TCB info parses");
        let level = tcb_info
            .tcb_levels
            .first_mut()
            .expect("fixture TCB info has a level");
        level.tcb_status = TcbStatus::UpToDate;
        level.tcb.pce_svn = pck.pce_svn + 1;
        for (component, have) in level.tcb.tdx_components.iter_mut().zip(report.tee_tcb_svn) {
            component.svn = have + 1;
        }
        for (component, have) in level.tcb.sgx_components.iter_mut().zip(pck.cpu_svn) {
            component.svn = have + 1;
        }
        for identity in &mut tcb_info.tdx_module_identities {
            for level in &mut identity.tcb_levels {
                level.tcb_status = TcbStatus::UpToDate;
                level.tcb.isvsvn = tdx_module(&report.tee_tcb_svn).1 + 1;
            }
        }
        tcb_info
    }

    fn verdict(status: TcbStatus, evaluation_data_set: u32) -> TcbVerdict {
        let mut claims = fixture_claims();
        claims.tcb.status = status;
        let mut tcb_info = parse_tcb_info(&served().1).expect("fixture TCB info parses");
        tcb_info.tcb_evaluation_data_number = evaluation_data_set;
        TcbVerdict::Verified {
            tcb_info,
            claims,
            shortfalls: vec![],
        }
    }

    fn rejected() -> TcbVerdict {
        TcbVerdict::Rejected("Intel's PCS did not respond".to_owned())
    }

    fn row(set: TcbEvaluationDataSet, verdict: TcbVerdict) -> IntelVerdict {
        IntelVerdict { set, verdict }
    }

    fn standard(status: TcbStatus) -> IntelVerdict {
        row(
            TcbEvaluationDataSet::Standard,
            verdict(status, STANDARD_SET),
        )
    }

    fn between(status: TcbStatus) -> IntelVerdict {
        row(
            TcbEvaluationDataSet::Number(BETWEEN_SET),
            verdict(status, BETWEEN_SET),
        )
    }

    fn early(status: TcbStatus) -> IntelVerdict {
        row(TcbEvaluationDataSet::Early, verdict(status, EARLY_SET))
    }

    fn report(intel: Vec<IntelVerdict>) -> Report {
        let (quote, _) = served();
        Report {
            td_report: td_report(&quote),
            served: TcbVerdict::Rejected("not under test".to_owned()),
            intel,
        }
    }

    fn demoted_by(set: u32) -> Option<UpcomingDemotion> {
        Some(UpcomingDemotion {
            cleared: STANDARD_SET,
            demoted: set,
        })
    }

    #[rstest]
    #[case::early_alone_demotes(
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::UpToDate), early(TcbStatus::OutOfDate)],
        demoted_by(EARLY_SET)
    )]
    #[case::the_set_between_demotes_first(
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::OutOfDate), early(TcbStatus::OutOfDate)],
        demoted_by(BETWEEN_SET)
    )]
    #[case::software_hardening_demotes_too(
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::SWHardeningNeeded), early(TcbStatus::UpToDate)],
        demoted_by(BETWEEN_SET)
    )]
    #[case::no_set_between(
        vec![standard(TcbStatus::UpToDate), early(TcbStatus::OutOfDate)],
        demoted_by(EARLY_SET)
    )]
    #[case::set_between_not_verified(
        vec![
            standard(TcbStatus::UpToDate),
            row(TcbEvaluationDataSet::Number(BETWEEN_SET), rejected()),
            early(TcbStatus::OutOfDate),
        ],
        demoted_by(EARLY_SET)
    )]
    #[case::nothing_ahead_demotes(
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::UpToDate), early(TcbStatus::UpToDate)],
        None
    )]
    #[case::standard_already_demotes(
        vec![standard(TcbStatus::OutOfDate), between(TcbStatus::UpToDate), early(TcbStatus::OutOfDate)],
        None
    )]
    #[case::early_already_promoted(
        vec![
            standard(TcbStatus::UpToDate),
            row(TcbEvaluationDataSet::Early, verdict(TcbStatus::OutOfDate, STANDARD_SET)),
        ],
        None
    )]
    #[case::standard_not_verified(
        vec![row(TcbEvaluationDataSet::Standard, rejected()), early(TcbStatus::OutOfDate)],
        None
    )]
    #[case::early_not_verified(
        vec![standard(TcbStatus::UpToDate), row(TcbEvaluationDataSet::Early, rejected())],
        None
    )]
    #[case::only_standard_asked_for(vec![standard(TcbStatus::UpToDate)], None)]
    #[case::only_early_asked_for(vec![early(TcbStatus::OutOfDate)], None)]
    fn upcoming_demotion__should_name_the_lowest_set_ahead_of_an_up_to_date_standard_that_demotes(
        #[case] intel: Vec<IntelVerdict>,
        #[case] expected: Option<UpcomingDemotion>,
    ) {
        // Given
        let report = report(intel);

        // When
        let demotion = report.upcoming_demotion();

        // Then
        assert_eq!(demotion, expected);
    }

    #[rstest]
    #[case::standard_decides_by_default(
        None,
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::OutOfDate), early(TcbStatus::OutOfDate)],
        true
    )]
    #[case::demoted_standard_fails_by_default(
        None,
        vec![standard(TcbStatus::OutOfDate), early(TcbStatus::UpToDate)],
        false
    )]
    #[case::requested_number_decides(
        Some(TcbEvaluationDataSet::Number(BETWEEN_SET)),
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::OutOfDate)],
        false
    )]
    #[case::requested_early_decides(
        Some(TcbEvaluationDataSet::Early),
        vec![standard(TcbStatus::OutOfDate), early(TcbStatus::UpToDate)],
        true
    )]
    #[case::requested_set_missing(
        Some(TcbEvaluationDataSet::Number(BETWEEN_SET)),
        vec![standard(TcbStatus::UpToDate)],
        false
    )]
    fn is_up_to_date_against__should_follow_the_requested_set_or_else_standard(
        #[case] requested: Option<TcbEvaluationDataSet>,
        #[case] intel: Vec<IntelVerdict>,
        #[case] expected: bool,
    ) {
        // Given
        let report = report(intel);

        // When
        let up_to_date = report.is_up_to_date_against(requested);

        // Then
        assert_eq!(up_to_date, expected);
    }

    #[rstest]
    #[case::one_set_between(
        verdict(TcbStatus::UpToDate, STANDARD_SET),
        verdict(TcbStatus::OutOfDate, EARLY_SET),
        vec![BETWEEN_SET]
    )]
    #[case::two_sets_between(
        verdict(TcbStatus::UpToDate, 20),
        verdict(TcbStatus::OutOfDate, 23),
        vec![21, 22]
    )]
    #[case::adjacent_sets(
        verdict(TcbStatus::UpToDate, STANDARD_SET),
        verdict(TcbStatus::OutOfDate, BETWEEN_SET),
        vec![]
    )]
    #[case::early_already_promoted(
        verdict(TcbStatus::UpToDate, STANDARD_SET),
        verdict(TcbStatus::UpToDate, STANDARD_SET),
        vec![]
    )]
    #[case::standard_not_verified(rejected(), verdict(TcbStatus::OutOfDate, EARLY_SET), vec![])]
    #[case::early_not_verified(verdict(TcbStatus::UpToDate, STANDARD_SET), rejected(), vec![])]
    fn sets_between__should_span_the_sets_strictly_between_standard_and_early(
        #[case] standard: TcbVerdict,
        #[case] early: TcbVerdict,
        #[case] expected: Vec<u32>,
    ) {
        // When
        let between: Vec<u32> = sets_between(&standard, &early).collect();

        // Then
        assert_eq!(between, expected);
    }

    async fn fake_intel(set: TcbEvaluationDataSet) -> TcbVerdict {
        match set {
            TcbEvaluationDataSet::Standard => verdict(TcbStatus::UpToDate, STANDARD_SET),
            TcbEvaluationDataSet::Early => verdict(TcbStatus::OutOfDate, EARLY_SET),
            TcbEvaluationDataSet::Number(number) => verdict(TcbStatus::OutOfDate, number),
        }
    }

    #[rstest]
    #[case::every_set_from_standard_to_early(
        None,
        vec![standard(TcbStatus::UpToDate), between(TcbStatus::OutOfDate), early(TcbStatus::OutOfDate)]
    )]
    #[case::only_the_requested_set(
        Some(TcbEvaluationDataSet::Number(BETWEEN_SET)),
        vec![between(TcbStatus::OutOfDate)]
    )]
    #[tokio::test]
    async fn intel_verdicts__should_list_the_requested_set_or_else_every_set_from_standard_to_early(
        #[case] requested: Option<TcbEvaluationDataSet>,
        #[case] expected: Vec<IntelVerdict>,
    ) {
        // When
        let intel = intel_verdicts(requested, fake_intel).await;

        // Then
        assert_eq!(intel, expected);
    }

    #[rstest]
    #[case(verdict(TcbStatus::UpToDate, STANDARD_SET), true)]
    #[case(verdict(TcbStatus::OutOfDate, STANDARD_SET), false)]
    #[case(verdict(TcbStatus::SWHardeningNeeded, STANDARD_SET), false)]
    #[case(rejected(), false)]
    fn is_up_to_date__should_hold_only_for_a_verified_up_to_date_row(
        #[case] verdict: TcbVerdict,
        #[case] expected: bool,
    ) {
        // When
        let up_to_date = verdict.is_up_to_date();

        // Then
        assert_eq!(up_to_date, expected);
    }

    #[test]
    fn evaluate__should_report_the_platform_the_quote_describes() {
        // Given
        let (quote, collateral) = served();

        // When
        let verdict = evaluate(
            &quote,
            &td_report(&quote),
            &collateral,
            VALID_ATTESTATION_TIMESTAMP,
        );

        // Then
        let TcbVerdict::Verified {
            claims, shortfalls, ..
        } = verdict
        else {
            panic!("the fixture collateral should verify");
        };
        let report = claims.report.as_td10().expect("fixture is a TDX quote");
        assert_eq!(hex::encode_upper(claims.platform.pck.fmspc), "B0C06F000000");
        assert_eq!(
            tdx_module(&report.tee_tcb_svn),
            (Some("TDX_01".to_owned()), 11)
        );
        assert_eq!(claims.platform.pck.pce_svn, 11);
        assert_eq!(claims.tcb.status, TcbStatus::UpToDate);
        assert!(shortfalls.is_empty());
    }

    #[test]
    fn evaluate__should_reject_collateral_that_has_expired() {
        // Given
        let (quote, collateral) = served();
        let long_after_the_collateral_expired = VALID_ATTESTATION_TIMESTAMP + 365 * 24 * 60 * 60;

        // When
        let verdict = evaluate(
            &quote,
            &td_report(&quote),
            &collateral,
            long_after_the_collateral_expired,
        );

        // Then
        assert_matches!(verdict, TcbVerdict::Rejected(_));
    }

    #[test]
    fn shortfalls__should_name_every_svn_the_accepted_level_puts_out_of_reach() {
        // Given
        let claims = fixture_claims();
        let pck = &claims.platform.pck;
        let report = claims.report.as_td10().expect("fixture is a TDX quote");
        let tcb_info = demanding_tcb_info(pck, report);

        // When
        let shortfalls = shortfalls(&tcb_info, pck, report).unwrap();

        // Then
        let components: Vec<_> = shortfalls
            .iter()
            .map(|shortfall| shortfall.component)
            .collect();
        assert!(components.contains(&SvnComponent::TdxModuleIsvSvn));
        assert!(components.contains(&SvnComponent::Tdx(2)));
        assert!(components.contains(&SvnComponent::Sgx(0)));
        assert!(components.contains(&SvnComponent::PceSvn));
        assert!(
            shortfalls
                .iter()
                .all(|shortfall| shortfall.have + 1 == shortfall.needs)
        );
    }

    #[test]
    fn shortfalls__should_leave_the_module_components_to_the_module_identity() {
        // Given
        let claims = fixture_claims();
        let pck = &claims.platform.pck;
        let report = claims.report.as_td10().expect("fixture is a TDX quote");
        let tcb_info = demanding_tcb_info(pck, report);

        // When
        let shortfalls = shortfalls(&tcb_info, pck, report).unwrap();

        // Then
        let components: Vec<_> = shortfalls
            .iter()
            .map(|shortfall| shortfall.component)
            .collect();
        assert!(!components.contains(&SvnComponent::Tdx(0)));
        assert!(!components.contains(&SvnComponent::Tdx(1)));
    }

    #[test]
    fn shortfalls__should_stay_within_one_level_when_several_are_accepted() {
        // Given: two accepted levels the platform clears on different axes, so a
        // per-axis minimum across them would clear both and report nothing.
        let claims = fixture_claims();
        let pck = &claims.platform.pck;
        let report = claims.report.as_td10().expect("fixture is a TDX quote");
        let mut tcb_info = parse_tcb_info(&served().1).expect("fixture TCB info parses");
        let mut level_a = tcb_info.tcb_levels[0].clone();
        level_a.tcb_status = TcbStatus::UpToDate;
        level_a.tcb.sgx_components[0].svn = pck.cpu_svn[0] + 1;
        level_a.tcb.pce_svn = pck.pce_svn - 1;
        let mut level_b = level_a.clone();
        level_b.tcb.sgx_components[0].svn = pck.cpu_svn[0] - 1;
        level_b.tcb.pce_svn = pck.pce_svn + 1;
        tcb_info.tcb_levels = vec![level_a, level_b];

        // When
        let shortfalls = shortfalls(&tcb_info, pck, report).unwrap();

        // Then: exactly one axis short, and it comes from a single level.
        let components: Vec<_> = shortfalls
            .iter()
            .map(|shortfall| shortfall.component)
            .collect();
        assert!(
            components == [SvnComponent::Sgx(0)] || components == [SvnComponent::PceSvn],
            "reported {components:?}"
        );
    }

    #[test]
    fn shortfalls__should_be_empty_when_the_platform_clears_the_bar() {
        // Given
        let claims = fixture_claims();
        let tcb_info = parse_tcb_info(&served().1).unwrap();

        // When
        let shortfalls = shortfalls(
            &tcb_info,
            &claims.platform.pck,
            claims.report.as_td10().expect("fixture is a TDX quote"),
        )
        .unwrap();

        // Then
        assert!(shortfalls.is_empty());
    }

    #[test]
    fn shortfalls__should_fail_when_the_tcb_info_lacks_the_quoted_module_identity() {
        // Given
        let claims = fixture_claims();
        let mut tcb_info = parse_tcb_info(&served().1).unwrap();
        tcb_info.tdx_module_identities.clear();

        // When
        let shortfalls = shortfalls(
            &tcb_info,
            &claims.platform.pck,
            claims.report.as_td10().expect("fixture is a TDX quote"),
        );

        // Then
        let err = shortfalls.unwrap_err();
        assert!(err.to_string().contains("TDX_01"), "{err:#}");
    }

    #[cfg(feature = "external-services-tests")]
    fn must_be_set_number(collateral: anyhow::Result<QuoteCollateralV3>) -> u32 {
        parse_tcb_info(&collateral.expect("Intel serves the set"))
            .expect("TCB info parses")
            .tcb_evaluation_data_number
    }

    /// Guards that the `update` parameter still reaches Intel: were it ignored
    /// or renamed, both fetches would return the same set. Fails if Intel ever
    /// promotes the early set before publishing the next one.
    #[tokio::test]
    #[cfg(feature = "external-services-tests")]
    async fn fetch_from_intel__should_serve_an_early_set_ahead_of_the_standard_one() {
        // Given
        let (quote, _) = served();

        // When
        let (standard, early) = tokio::join!(
            fetch_from_intel(&quote, TcbEvaluationDataSet::Standard),
            fetch_from_intel(&quote, TcbEvaluationDataSet::Early),
        );

        // Then
        let (standard, early) = (must_be_set_number(standard), must_be_set_number(early));
        assert!(
            early > standard,
            "early set {early} is not ahead of {standard}"
        );
    }

    /// Guards that a set number still reaches Intel, which is the only way to
    /// fetch the sets between `standard` and `early`: were it ignored, `early`
    /// would come back as `standard`, and were it sent as `update=early`,
    /// `standard` would come back as `early`.
    #[tokio::test]
    #[cfg(feature = "external-services-tests")]
    async fn fetch_from_intel__should_serve_the_set_asked_for_by_number() {
        // Given
        let (quote, _) = served();
        let (standard, early) = tokio::join!(
            fetch_from_intel(&quote, TcbEvaluationDataSet::Standard),
            fetch_from_intel(&quote, TcbEvaluationDataSet::Early),
        );
        let (standard, early) = (must_be_set_number(standard), must_be_set_number(early));

        // When
        let (by_standard_number, by_early_number) = tokio::join!(
            fetch_from_intel(&quote, TcbEvaluationDataSet::Number(standard)),
            fetch_from_intel(&quote, TcbEvaluationDataSet::Number(early)),
        );

        // Then
        assert_eq!(
            (
                must_be_set_number(by_standard_number),
                must_be_set_number(by_early_number)
            ),
            (standard, early)
        );
    }

    #[test]
    fn tdx_module__should_name_no_identity_when_the_quote_selects_none() {
        // Given
        let mut tee_tcb_svn = [0u8; 16];
        tee_tcb_svn[0] = 11;

        // When
        let (identity, isv_svn) = tdx_module(&tee_tcb_svn);

        // Then
        assert_eq!(identity, None);
        assert_eq!(isv_svn, 11);
    }
}
