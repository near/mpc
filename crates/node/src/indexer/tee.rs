use std::future::{Future, IntoFuture};
use std::time::Duration;

use backon::{BackoffBuilder, ExponentialBuilder};
use chain_gateway::ChainGateway;
use futures::TryFutureExt as _;
use mpc_attestation::{attestation::UnixSeconds, connection_evidence::AllowlistsAtBlock};
use near_contract_transport::{ObservedState, ViewContract};
use near_mpc_contract_interface::client::MpcContractHandle;
use near_mpc_contract_interface::types::{
    AllowedMpcDockerImageHash, Ed25519PublicKey, StoredAttestation,
};
use tokio::sync::watch;

use crate::metrics::{MPC_ALLOWLIST_READ_FAILURES_TOTAL, MPC_ATTESTED_CONNECTIONS_ENFORCED};
use crate::tee::attestation_freshness_metrics;
use crate::trait_extensions::convert_to_contract_dto;

const TEE_STATE_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MIN_BACKOFF_DURATION: Duration = Duration::from_secs(1);
const MAX_BACKOFF_DURATION: Duration = Duration::from_mins(1);

async fn monitor_tee_state<Fetcher, T, FetcherResponse, E>(
    sender: watch::Sender<T>,
    fetch_tee_state: &Fetcher,
) where
    T: PartialEq,
    Fetcher: Fn() -> FetcherResponse + Send + Sync,
    FetcherResponse: IntoFuture<Output = Result<ObservedState<T>, E>>,
    FetcherResponse::IntoFuture: Send,
    E: std::fmt::Debug,
{
    loop {
        tokio::time::sleep(TEE_STATE_REFRESH_INTERVAL).await;
        let tee_state = read_until_success(fetch_tee_state).await.value;
        sender.send_if_modified(|previous_tee_state| {
            if *previous_tee_state != tee_state {
                *previous_tee_state = tee_state;
                true
            } else {
                false
            }
        });
    }
}

async fn read_until_success<Read, T, E>(read: impl Fn() -> Read) -> T
where
    Read: IntoFuture<Output = Result<T, E>>,
    E: std::fmt::Debug,
{
    let mut backoff = ExponentialBuilder::default()
        .with_min_delay(MIN_BACKOFF_DURATION)
        .with_max_delay(MAX_BACKOFF_DURATION)
        .without_max_times()
        .with_jitter()
        .build();

    loop {
        match read().await {
            Ok(value) => break value,
            Err(e) => {
                tracing::error!(target: "mpc", "error reading tee state from chain: {:?}", e);

                let backoff_duration = backoff.next().unwrap_or(MAX_BACKOFF_DURATION);
                tokio::time::sleep(backoff_duration).await;
            }
        };
    }
}

pub async fn monitor_allowed_docker_images<V: ViewContract + Clone + Send + Sync + 'static>(
    sender: watch::Sender<Vec<AllowedMpcDockerImageHash>>,
    contract: MpcContractHandle<V>,
) {
    let fetcher = { || contract.allowed_docker_image_hashes() };

    monitor_tee_state(sender, &fetcher).await
}

pub async fn monitor_my_attestation<V: ViewContract + Clone + Send + Sync + 'static>(
    sender: watch::Sender<Option<StoredAttestation>>,
    contract: MpcContractHandle<V>,
    tls_public_key: Ed25519PublicKey,
) {
    let fetcher = async || {
        contract
            .get_attestation(&tls_public_key)
            .await
            .inspect(|observed| {
                attestation_freshness_metrics::record_stored_attestation(observed.value.as_ref())
            })
    };

    monitor_tee_state(sender, &fetcher).await
}

/// What the contract says about the evidence on P2P connections, read at one final block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePolicy {
    pub allowlists: AllowlistsAtBlock,
    /// Whether nodes close a connection when the evidence of one end doesn't pass.
    pub enforced: bool,
}

/// Returns once the first read succeeds, then keeps reading in the background. Every read is
/// published, since the time moves even when nothing else changes. One that fails leaves the last
/// result in place.
pub async fn monitor_evidence_policy(
    contract: MpcContractHandle<ChainGateway>,
) -> watch::Receiver<EvidencePolicy> {
    keep_reading_evidence_policy(move || {
        let contract = contract.clone();
        async move {
            let view = contract.caller().view_at_latest_final_block().await?;
            let block_time = UnixSeconds(view.block_time().as_secs());
            read_evidence_policy(contract.map_caller(|_| view), block_time).await
        }
    })
    .await
}

async fn keep_reading_evidence_policy<Read>(
    read: impl Fn() -> Read + Send + Sync + 'static,
) -> watch::Receiver<EvidencePolicy>
where
    Read: Future<Output = anyhow::Result<EvidencePolicy>> + Send,
{
    let read = move || {
        read()
            .inspect_ok(|policy| MPC_ATTESTED_CONNECTIONS_ENFORCED.set(policy.enforced.into()))
            .inspect_err(|_| MPC_ALLOWLIST_READ_FAILURES_TOTAL.inc())
    };

    let (sender, receiver) = watch::channel(read_until_success(&read).await);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TEE_STATE_REFRESH_INTERVAL).await;
            sender.send_replace(read_until_success(&read).await);
        }
    });
    receiver
}

async fn read_evidence_policy<V: ViewContract + Clone + Send + 'static>(
    contract: MpcContractHandle<V>,
    block_time: UnixSeconds,
) -> anyhow::Result<EvidencePolicy> {
    let (images, launchers, os_measurements, enforced) = tokio::try_join!(
        contract.allowed_docker_image_hashes(),
        contract.allowed_launcher_compose_hashes(),
        contract.allowed_os_measurements(),
        contract.enforces_attested_connections(),
    )?;
    let allowlists = AllowlistsAtBlock {
        block_time,
        node_image_hashes: images.value.iter().map(|image| image.image_hash).collect(),
        launcher_compose_hashes: launchers.value,
        os_measurements: os_measurements
            .value
            .iter()
            .map(convert_to_contract_dto::to_attestation_measurements)
            .collect(),
    };
    Ok(EvidencePolicy {
        allowlists,
        enforced,
    })
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use futures::{FutureExt as _, future::BoxFuture};
    use mpc_attestation::attestation::{ExpectedMeasurements, Measurements};
    use near_contract_transport::mock::{MockViewContract, MockViewError};
    use near_mpc_contract_interface::{
        method_names::{
            ALLOWED_DOCKER_IMAGE_HASHES, ALLOWED_LAUNCHER_COMPOSE_HASHES, ALLOWED_OS_MEASUREMENTS,
            CONFIG,
        },
        types as dtos,
    };
    use serial_test::serial;
    use std::sync::Arc;
    use tokio::sync::{Mutex, mpsc};

    fn policy_at(block_time: u64, enforced: bool) -> EvidencePolicy {
        let allowlists = AllowlistsAtBlock {
            block_time: UnixSeconds(block_time),
            node_image_hashes: vec![[1; 32].into()],
            launcher_compose_hashes: vec![[2; 32].into()],
            os_measurements: vec![ExpectedMeasurements {
                rtmrs: Measurements {
                    mrtd: [3; 48],
                    rtmr0: [4; 48],
                    rtmr1: [5; 48],
                    rtmr2: [6; 48],
                },
                key_provider_event_digest: [7; 48],
            }],
        };
        EvidencePolicy {
            allowlists,
            enforced,
        }
    }

    type ReadResult = anyhow::Result<EvidencePolicy>;

    /// Reads that return the given results in turn and then wait for more.
    fn reads(
        results: impl IntoIterator<Item = ReadResult>,
    ) -> (
        mpsc::UnboundedSender<ReadResult>,
        impl Fn() -> BoxFuture<'static, ReadResult>,
    ) {
        let (sender, receiver) = mpsc::unbounded_channel();
        for result in results {
            sender.send(result).unwrap();
        }
        let receiver = Arc::new(Mutex::new(receiver));
        let read = move || {
            let receiver = receiver.clone();
            async move { receiver.lock().await.recv().await.unwrap() }.boxed()
        };
        (sender, read)
    }

    #[tokio::test(start_paused = true)]
    #[serial(evidence_policy_metrics)]
    async fn keep_reading_evidence_policy__should_not_return_before_a_read_succeeds() {
        // Given
        let (results, read) = reads([Err(anyhow!("first read"))]);
        let monitor = tokio::spawn(keep_reading_evidence_policy(read));

        // When
        tokio::time::sleep(TEE_STATE_REFRESH_INTERVAL * 3).await;
        let returned_early = monitor.is_finished();
        results.send(Ok(policy_at(1, true))).unwrap();
        let receiver = monitor.await.unwrap();

        // Then
        assert!(!returned_early);
        assert_eq!(*receiver.borrow(), policy_at(1, true));
    }

    #[tokio::test(start_paused = true)]
    #[serial(evidence_policy_metrics)]
    async fn keep_reading_evidence_policy__should_move_the_time_when_no_list_changes() {
        // Given
        let (_results, read) = reads([Ok(policy_at(1, false)), Ok(policy_at(2, false))]);
        let receiver = keep_reading_evidence_policy(read).await;

        // When
        tokio::time::sleep(TEE_STATE_REFRESH_INTERVAL * 3).await;

        // Then
        assert_eq!(*receiver.borrow(), policy_at(2, false));
    }

    #[tokio::test(start_paused = true)]
    #[serial(evidence_policy_metrics)]
    async fn keep_reading_evidence_policy__should_count_a_failed_read_and_keep_the_last_result() {
        // Given
        let (_results, read) = reads([Ok(policy_at(1, true)), Err(anyhow!("second read"))]);
        let failures_before = MPC_ALLOWLIST_READ_FAILURES_TOTAL.get();
        let receiver = keep_reading_evidence_policy(read).await;

        // When
        tokio::time::sleep(TEE_STATE_REFRESH_INTERVAL * 3).await;

        // Then
        assert_eq!(*receiver.borrow(), policy_at(1, true));
        assert_eq!(MPC_ATTESTED_CONNECTIONS_ENFORCED.get(), 1);
        assert_eq!(MPC_ALLOWLIST_READ_FAILURES_TOTAL.get(), failures_before + 1);
    }

    #[tokio::test]
    async fn read_evidence_policy__should_return_every_list_with_the_time_of_the_block() {
        // Given
        let expected = policy_at(1, true);
        let allowlists = &expected.allowlists;
        let images = vec![AllowedMpcDockerImageHash {
            image_hash: allowlists.node_image_hashes[0],
            expiry_timestamp_seconds: None,
        }];
        let os_measurements = vec![dtos::ExpectedMeasurements {
            mrtd: [3; 48].into(),
            rtmr0: [4; 48].into(),
            rtmr1: [5; 48].into(),
            rtmr2: [6; 48].into(),
            key_provider_event_digest: [7; 48].into(),
        }];
        let viewer = MockViewContract::new(Err(MockViewError("no other view is expected")));
        for (method, list) in [
            (ALLOWED_DOCKER_IMAGE_HASHES, serde_json::to_vec(&images)),
            (
                ALLOWED_LAUNCHER_COMPOSE_HASHES,
                serde_json::to_vec(&allowlists.launcher_compose_hashes),
            ),
            (
                ALLOWED_OS_MEASUREMENTS,
                serde_json::to_vec(&os_measurements),
            ),
            (
                CONFIG,
                serde_json::to_vec(&serde_json::json!({"enforce_attested_connections": true})),
            ),
        ] {
            viewer.set_view_response_for_method(
                method,
                Ok(ObservedState {
                    observed_at: 0.into(),
                    value: list.unwrap(),
                }),
            );
        }
        let contract = MpcContractHandle::new(viewer, "mpc.near".parse().unwrap());

        // When
        let result = read_evidence_policy(contract, allowlists.block_time).await;

        // Then
        assert_eq!(result.unwrap(), expected);
    }
}
