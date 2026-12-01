use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use ed25519_dalek::SigningKey;
use near_mpc_contract_interface::types::BackupServiceInfo;
use rand::Rng;
use tempfile::TempDir;
use tokio::sync::{RwLock, watch};

use crate::{
    config::AesKey256,
    keyshare::{self, Keyshare, KeyshareStorage},
    migration_service::{
        types::MigrationInfo,
        web::{server, types::WebServerState},
    },
    p2p::testing::TestPorts,
};

pub struct TestSetup {
    pub backup_encryption_key: AesKey256,
    pub client_key: SigningKey,
    pub server_key: SigningKey,
    pub target_address: SocketAddr,
    pub migration_state_sender: watch::Sender<MigrationInfo>,
    pub import_keyshares_receiver: watch::Receiver<Vec<Keyshare>>,
    pub keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    pub _tmpdir: TempDir,
}

pub async fn setup(
    ports: TestPorts,
    rng: &mut (impl rand::CryptoRng + rand::RngCore),
) -> TestSetup {
    let backup_encryption_key: AesKey256 = rng.r#gen::<[u8; 32]>().into();
    let client_key = SigningKey::generate(rng);
    let server_key = SigningKey::generate(rng);

    let port: u16 = ports.migration_web_ui_port(0);
    let target_address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);

    let (migration_state_sender, migration_state_receiver) = watch::channel(MigrationInfo {
        backup_service_info: Some(BackupServiceInfo {
            public_key: (&client_key.verifying_key()).into(),
        }),
        active_migration: false,
    });

    let (storage, _tmpdir) = keyshare::generate_key_storage().await;
    let keyshare_storage = Arc::new(RwLock::new(storage));

    let (import_keyshares_sender, import_keyshares_receiver) = watch::channel(vec![]);
    let web_server_state = Arc::new(WebServerState {
        import_keyshares_sender: import_keyshares_sender.clone(),
        keyshare_storage: keyshare_storage.clone(),
        backup_encryption_key: backup_encryption_key.clone(),
        onboarded: watch::channel(true).1,
    });
    server::start_web_server(
        web_server_state.clone(),
        target_address,
        migration_state_receiver,
        &server_key,
    )
    .await
    .expect("Web server should start successfully for test setup");

    TestSetup {
        backup_encryption_key,
        client_key,
        server_key,
        target_address,
        migration_state_sender,
        import_keyshares_receiver,
        keyshare_storage,
        _tmpdir,
    }
}
