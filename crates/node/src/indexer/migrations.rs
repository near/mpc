use ed25519_dalek::VerifyingKey;
use near_account_id::AccountId;
use near_contract_transport::ViewContract;
use near_mpc_contract_interface::client::MpcContractHandle;
pub use near_mpc_contract_interface::types::MigrationInfo as ContractMigrationInfo;
use tokio::sync::watch;

use crate::indexer;
use crate::migration_service::types::MigrationInfo;

const MIGRATION_INFO_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Blocks until the indexer has a current view of the blockchain.
/// Spawns a monitoring task to fetch the migration info from the contract.
/// Returns a tokio watch channel on which the latest migration state can be watched.
///
/// The interval checking for new values is defined by [`MIGRATION_INFO_REFRESH_INTERVAL`]
pub async fn monitor_migrations<V: ViewContract + Clone + Send + Sync + 'static>(
    contract: MpcContractHandle<V>,
    migration_state_sender: watch::Sender<(u64, ContractMigrationInfo)>,
    my_near_account_id: AccountId,
    my_p2p_public_key: VerifyingKey,
) -> watch::Receiver<MigrationInfo> {
    let init_response = fetch_migrations_once(&contract).await;
    let init_migration_state = MigrationInfo::from_contract_state(
        &my_near_account_id,
        &my_p2p_public_key,
        &init_response.1,
    );

    let (sender, receiver) = watch::channel(init_migration_state);

    tokio::spawn({
        let mut interval = tokio::time::interval(MIGRATION_INFO_REFRESH_INTERVAL);
        async move {
            loop {
                interval.tick().await;
                let response = fetch_migrations_once(&contract).await;
                tracing::debug!(target: "indexer", "fetched mpc migration state at block {}: {:?}", response.0, response.1);

                let mut migration_info_changed = false;
                migration_state_sender.send_if_modified(|watched_state| {
                    migration_info_changed = watched_state.1 != response.1;
                    if *watched_state != response {
                        if migration_info_changed {
                            tracing::info!("contract migration state changed: {:?}", response);
                        }
                        *watched_state = response.clone();
                        true
                    } else {
                        false
                    }
                });

                // Re-deriving an unchanged view would repeat its diagnostics on every tick.
                if !migration_info_changed {
                    continue;
                }

                let my_migration_state = MigrationInfo::from_contract_state(
                    &my_near_account_id,
                    &my_p2p_public_key,
                    &response.1,
                );
                sender.send_if_modified(|watched_state| {
                    if *watched_state != my_migration_state {
                        tracing::info!("my migration state changed: {:?}", my_migration_state);
                        *watched_state = my_migration_state;
                        true
                    } else {
                        false
                    }
                });
            }
        }
    });

    receiver
}

async fn fetch_migrations_once<C: ViewContract + Clone + Send + 'static>(
    contract: &MpcContractHandle<C>,
) -> (u64, ContractMigrationInfo) {
    loop {
        tracing::debug!(target: "indexer", "querying migration state");

        match contract.migration_info().await {
            Ok(observed) => {
                return (observed.observed_at.into(), observed.value);
            }
            Err(e) => {
                indexer::log_contract_read_error(
                    "error reading config from chain during migration_info",
                    &e,
                );
                tokio::time::sleep(MIGRATION_INFO_REFRESH_INTERVAL).await;
            }
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::sync::{Arc, Mutex};

    use near_contract_transport::mock::{MockViewContract, MockViewError};
    use near_mpc_contract_interface::client::MpcContractHandle;
    use rstest::rstest;
    use tracing::{Event, Level, Subscriber};
    use tracing_subscriber::layer::{self, SubscriberExt};
    use tracing_subscriber::util::SubscriberInitExt;

    use super::*;

    const NOT_INITIALIZED_VIEW_ERROR: &str = "Function call returned an error: wasm execution failed with error: HostError(GuestPanic { panic_msg: \"Calling default not allowed.\" })";

    #[derive(Clone, Default)]
    struct RecordLevels(Arc<Mutex<Vec<Level>>>);

    impl<S: Subscriber> layer::Layer<S> for RecordLevels {
        fn on_event(&self, event: &Event<'_>, _ctx: layer::Context<'_, S>) {
            self.0.lock().unwrap().push(*event.metadata().level());
        }
    }

    #[rstest]
    #[case::contract_not_initialized(NOT_INITIALIZED_VIEW_ERROR, false)]
    #[case::other_view_error("connection refused", true)]
    #[tokio::test(start_paused = true)]
    async fn fetch_migrations_once__should_log_an_error_unless_the_contract_is_not_initialized(
        #[case] view_error: &'static str,
        #[case] expect_error_log: bool,
    ) {
        // Given
        let levels = RecordLevels::default();
        let _subscriber = tracing_subscriber::registry()
            .with(levels.clone())
            .set_default();
        let viewer = MockViewContract::new(Err(MockViewError(view_error)));
        let contract = MpcContractHandle::new(viewer, "mpc.near".parse().unwrap());

        // When
        let fetched = tokio::time::timeout(
            MIGRATION_INFO_REFRESH_INTERVAL * 5,
            fetch_migrations_once(&contract),
        )
        .await;

        // Then
        assert!(
            fetched.is_err(),
            "every view failed, so the fetch should still retry"
        );
        let logged_error = levels.0.lock().unwrap().contains(&Level::ERROR);
        assert_eq!(logged_error, expect_error_log);
    }
}
