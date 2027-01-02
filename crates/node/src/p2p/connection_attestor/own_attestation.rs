//! The attestation that this node shows its peers.

use super::CheckResult;
use crate::{
    indexer::tee::EvidencePolicy,
    metrics::networking_metrics::OWN_EVIDENCE_RENEWALS,
    network::wire_format::EvidenceFailure,
    tee::remote_attestation::{self, GenerateAttestation},
};
use borsh::BorshDeserialize;
use mpc_attestation::{
    attestation::{Attestation, UnixSeconds, VerificationError, VerifiedAttestation},
    collateral::Collateral,
    connection_evidence::EvidenceError,
    report_data::ReportData,
};
use std::{io, path::PathBuf, time::Duration};
use tokio::{fs, sync::watch, task, time};

const RENEWAL_INTERVAL: Duration = Duration::from_hours(1);
const RETRY_INTERVAL: Duration = Duration::from_mins(1);

/// How long new collateral waits before this node shows it. Intel issues it about every hour, and
/// a peer rejects any that was issued after the last block that it read.
const SETTLING_TIME: Duration = Duration::from_mins(1);

/// Keeps the attestation that passes this node's own check and expires last. Its collateral is on
/// disk as well, so that a node can restart while no collateral server answers.
pub(super) struct OwnAttestation<G> {
    generator: G,
    report_data: ReportData,
    policy: watch::Receiver<EvidencePolicy>,
    collateral_file: PathBuf,
    /// One that doesn't pass is only shown for want of any that does, so that peers can name the
    /// reason.
    shown: watch::Sender<Option<Attestation>>,
    /// Of the attestation that is shown, or [`None`] if that one failed its check.
    expiry: Option<UnixSeconds>,
}

impl<G: GenerateAttestation + 'static> OwnAttestation<G> {
    /// Returns after the first attempt, and keeps renewing the attestation in the background.
    pub(super) async fn keep(
        generator: G,
        report_data: ReportData,
        policy: watch::Receiver<EvidencePolicy>,
        collateral_file: PathBuf,
    ) -> watch::Receiver<Option<Attestation>> {
        let (shown, receiver) = watch::channel(None);
        let mut own_attestation = Self {
            generator,
            report_data,
            policy,
            collateral_file,
            shown,
            expiry: None,
        };
        own_attestation.reuse_stored_collateral().await;
        if own_attestation.expiry.is_none() {
            own_attestation.renew().await;
        }
        tokio::spawn(async move {
            loop {
                time::sleep(own_attestation.time_to_renewal()).await;
                own_attestation.renew().await;
            }
        });
        receiver
    }

    async fn reuse_stored_collateral(&mut self) {
        let collateral = match self.stored_collateral().await {
            Ok(collateral) => collateral,
            Err(error) => {
                tracing::info!(%error, "no collateral to reuse for the node's evidence");
                return;
            }
        };
        if let Some(attestation) = self.generate(Some(collateral)).await
            && let Err(error) = self.offer(attestation)
        {
            tracing::info!(%error, "the node's evidence does not pass with the stored collateral");
        }
    }

    async fn renew(&mut self) {
        let Some(attestation) = self.generate(None).await else {
            return;
        };
        if self.passes_for(SETTLING_TIME) {
            time::sleep(SETTLING_TIME).await;
        }

        let previous_expiry = self.expiry;
        let result = self.offer(attestation);
        if let Err(error) = &result {
            tracing::warn!(%error, "the node's new evidence does not pass its own check");
        }
        let result = result.map_err(|error| EvidenceFailure::from(EvidenceError::from(error)));
        OWN_EVIDENCE_RENEWALS
            .with_label_values(&[&CheckResult::from(result).to_string()])
            .inc();
        if self.expiry > previous_expiry {
            self.store_collateral().await;
        }
    }

    async fn generate(&self, collateral: Option<Collateral>) -> Option<Attestation> {
        remote_attestation::generate_attestation(
            &self.generator,
            self.report_data.clone(),
            collateral,
        )
        .await
    }

    /// Shows this [`Attestation`] from now on, unless the current one passes and expires no sooner.
    fn offer(&mut self, attestation: Attestation) -> Result<(), VerificationError> {
        let allowlists = self.policy.borrow().allowlists.clone();
        let verified = allowlists.verify(&attestation, self.report_data.clone());
        let expiry = verified.as_ref().ok().and_then(VerifiedAttestation::expiry);
        if !self.passes_for(Duration::ZERO) || expiry > self.expiry {
            self.expiry = expiry;
            self.shown.send_replace(Some(attestation));
        }
        verified.map(|_| ())
    }

    fn time_to_renewal(&self) -> Duration {
        if self.passes_for(RENEWAL_INTERVAL) {
            RENEWAL_INTERVAL
        } else {
            RETRY_INTERVAL
        }
    }

    /// Whether the attestation that is shown passes and has at least this long until it expires.
    fn passes_for(&self, duration: Duration) -> bool {
        let now = self.policy.borrow().allowlists.block_time;
        let then = UnixSeconds(now.0.saturating_add(duration.as_secs()));
        self.expiry
            .is_some_and(|expiry| !expiry.has_expired_at(then))
    }

    async fn stored_collateral(&self) -> io::Result<Collateral> {
        Collateral::try_from_slice(&fs::read(&self.collateral_file).await?)
    }

    async fn store_collateral(&self) {
        let Some(Attestation::Dstack(attestation)) = self.shown.borrow().clone() else {
            return;
        };
        let path = self.collateral_file.clone();
        let result = task::spawn_blocking(move || {
            durable_fs::write_file_durably(&path, &borsh::to_vec(&attestation.collateral)?)
        })
        .await
        .unwrap_or_else(|error| Err(io::Error::other(error)));
        if let Err(error) = result {
            tracing::warn!(%error, "failed to store the collateral of the node's evidence");
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use mpc_attestation::{
        attestation::{DstackAttestation, MockAttestation},
        connection_evidence::AllowlistsAtBlock,
        report_data::ReportDataV1,
    };
    use rstest::rstest;
    use serial_test::serial;
    use std::{collections::VecDeque, sync::Mutex};
    use tee_authority::tee_authority::AttestationError;
    use test_utils::attestation::LATEST;
    use tokio::time::Instant;

    const DAY: u64 = 24 * 60 * 60;

    #[rstest]
    #[case::keeps_the_one_that_expires_last(
        [Some(expiring_in(2 * DAY)), Some(expiring_in(DAY)), Some(expiring_in(3 * DAY))],
        vec![(0, Some(expiring_in(2 * DAY))), (122, Some(expiring_in(3 * DAY)))]
    )]
    #[case::keeps_a_passing_one_when_a_renewal_fails(
        [Some(expiring_in(DAY)), None, Some(MockAttestation::Invalid)],
        vec![(0, Some(expiring_in(DAY)))]
    )]
    #[case::retries_soon_while_none_passes(
        [None, Some(MockAttestation::Invalid), Some(expiring_in(DAY))],
        vec![(0, None), (1, Some(MockAttestation::Invalid)), (2, Some(expiring_in(DAY)))]
    )]
    #[case::retries_soon_when_the_current_one_is_about_to_expire(
        [Some(expiring_in(600)), None, Some(expiring_in(DAY))],
        vec![(0, Some(expiring_in(600))), (3, Some(expiring_in(DAY)))]
    )]
    #[case::shows_a_new_one_at_once_when_the_current_one_expires_within_the_settling_time(
        [Some(expiring_in(150)), None, Some(expiring_in(DAY))],
        vec![(0, Some(expiring_in(150))), (2, Some(expiring_in(DAY)))]
    )]
    #[case::names_the_reason_when_the_current_one_has_expired(
        [Some(expiring_in(60)), None, Some(MockAttestation::Invalid)],
        vec![(0, Some(expiring_in(60))), (2, Some(MockAttestation::Invalid))]
    )]
    #[tokio::test(start_paused = true)]
    #[serial(own_evidence_renewals)]
    async fn keep__should_renew_the_attestation(
        #[case] generated: [Option<MockAttestation>; 3],
        #[case] shown_from_minute: Vec<(u64, Option<MockAttestation>)>,
    ) {
        // Given
        let directory = tempfile::tempdir().unwrap();
        let generator = ScriptedGenerator(Mutex::new(generated.into()));

        // When
        let start = Instant::now();
        let mut shown = OwnAttestation::keep(
            generator,
            report_data(),
            policy(),
            directory.path().join("collateral"),
        )
        .await;
        let mut history = vec![(0, shown_mock(&mut shown))];
        while let Ok(Ok(())) = time::timeout_at(start + 3 * RENEWAL_INTERVAL, shown.changed()).await
        {
            history.push((start.elapsed().as_secs() / 60, shown_mock(&mut shown)));
        }

        // Then
        assert_eq!(history, shown_from_minute);
    }

    #[tokio::test(start_paused = true)]
    #[serial(own_evidence_renewals)]
    async fn keep__should_count_how_renewals_pass_its_own_check() {
        // Given
        let directory = tempfile::tempdir().unwrap();
        let generator = ScriptedGenerator(Mutex::new(
            [
                Some(expiring_in(DAY)),
                None,
                Some(MockAttestation::Invalid),
                Some(MockAttestation::Invalid),
            ]
            .into(),
        ));
        let counts = || {
            ["passed", "code_not_allowed"]
                .map(|result| OWN_EVIDENCE_RENEWALS.with_label_values(&[result]).get())
        };
        let [passed, not_allowed] = counts();

        // When
        OwnAttestation::keep(
            generator,
            report_data(),
            policy(),
            directory.path().join("collateral"),
        )
        .await;
        time::sleep(4 * RENEWAL_INTERVAL).await;

        // Then
        assert_eq!(counts(), [passed + 1, not_allowed + 2]);
    }

    #[rstest]
    #[case::stored_by_an_earlier_run(stored(LATEST.collateral()), false, Some(LATEST.collateral()))]
    #[case::not_passing(stored(unsigned_collateral()), false, Some(unsigned_collateral()))]
    #[case::not_passing_but_a_server_answers(
        stored(unsigned_collateral()),
        true,
        Some(LATEST.collateral())
    )]
    #[case::unreadable(vec![42; 100], false, None)]
    #[case::unreadable_but_a_server_answers(vec![42; 100], true, Some(LATEST.collateral()))]
    #[tokio::test]
    #[serial(own_evidence_renewals)]
    async fn keep__should_reuse_the_collateral_on_disk(
        #[case] stored: Vec<u8>,
        #[case] server_answers: bool,
        #[case] expected: Option<Collateral>,
    ) {
        // Given
        let directory = tempfile::tempdir().unwrap();
        let collateral_file = directory.path().join("collateral");
        fs::write(&collateral_file, stored).await.unwrap();

        // When
        let shown = OwnAttestation::keep(
            DstackGenerator { server_answers },
            report_data(),
            policy(),
            collateral_file,
        )
        .await;

        // Then
        assert_eq!(
            borsh::to_vec(&*shown.borrow()).unwrap(),
            borsh::to_vec(&expected.map(attestation_with)).unwrap()
        );
    }

    #[tokio::test]
    #[serial(own_evidence_renewals)]
    async fn keep__should_store_the_collateral_that_it_fetched() {
        // Given
        let directory = tempfile::tempdir().unwrap();
        let collateral_file = directory.path().join("collateral");

        // When
        OwnAttestation::keep(
            DstackGenerator {
                server_answers: true,
            },
            report_data(),
            policy(),
            collateral_file.clone(),
        )
        .await;

        // Then
        assert_eq!(
            fs::read(collateral_file).await.unwrap(),
            stored(LATEST.collateral())
        );
    }

    struct ScriptedGenerator(Mutex<VecDeque<Option<MockAttestation>>>);

    impl GenerateAttestation for ScriptedGenerator {
        async fn generate_attestation(
            &self,
            _report_data: ReportData,
            _collateral: Option<Collateral>,
        ) -> Result<Attestation, AttestationError> {
            let next = self.0.lock().unwrap().pop_front().flatten();
            next.map(Attestation::Mock)
                .ok_or(AttestationError::InvalidEndpoint)
        }
    }

    /// Stands for dstack, which always gives a quote, and a server that may not answer.
    struct DstackGenerator {
        server_answers: bool,
    }

    impl GenerateAttestation for DstackGenerator {
        async fn generate_attestation(
            &self,
            _report_data: ReportData,
            collateral: Option<Collateral>,
        ) -> Result<Attestation, AttestationError> {
            let fetched = self.server_answers.then(|| LATEST.collateral());
            collateral
                .or(fetched)
                .map(attestation_with)
                .ok_or(AttestationError::InvalidEndpoint)
        }
    }

    fn attestation_with(collateral: Collateral) -> Attestation {
        Attestation::Dstack(DstackAttestation {
            collateral,
            ..LATEST.dstack_attestation_inner()
        })
    }

    fn unsigned_collateral() -> Collateral {
        Collateral {
            tcb_info_signature: vec![],
            ..LATEST.collateral()
        }
    }

    fn stored(collateral: Collateral) -> Vec<u8> {
        borsh::to_vec(&collateral).unwrap()
    }

    fn report_data() -> ReportData {
        ReportDataV1::new(LATEST.p2p_tls_key(), LATEST.account_key()).into()
    }

    /// Its time moves along with the clock of the test.
    fn policy() -> watch::Receiver<EvidencePolicy> {
        let (sender, policy) = watch::channel(EvidencePolicy {
            allowlists: AllowlistsAtBlock {
                block_time: UnixSeconds(LATEST.valid_timestamp),
                node_image_hashes: vec![LATEST.image_digest()],
                launcher_compose_hashes: vec![LATEST.launcher_compose_digest()],
                os_measurements: vec![LATEST.measurements],
            },
            enforced: false,
        });
        tokio::spawn(async move {
            loop {
                time::sleep(Duration::from_secs(1)).await;
                sender.send_modify(|policy| policy.allowlists.block_time.0 += 1);
            }
        });
        policy
    }

    fn expiring_in(seconds: u64) -> MockAttestation {
        MockAttestation::Valid.with_expiry_capped_at(LATEST.valid_timestamp + seconds)
    }

    fn shown_mock(shown: &mut watch::Receiver<Option<Attestation>>) -> Option<MockAttestation> {
        match shown.borrow_and_update().clone() {
            Some(Attestation::Mock(mock)) => Some(mock),
            _ => None,
        }
    }
}
