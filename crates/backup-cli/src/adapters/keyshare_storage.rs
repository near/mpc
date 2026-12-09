use mpc_node::config::AesKey128;
use mpc_node::keyshare::{
    Keyshare, local::LocalPermanentKeyStorageBackend, permanent::PermanentKeyStorage,
    permanent::PermanentKeyshareData,
};
use std::path::PathBuf;

use crate::ports::KeyShareRepository;

/// Adapter that provides simple keyshare persistence for the backup service.
///
/// This uses the MPC node's [`PermanentKeyStorage`] to store keyshares locally
/// in an encrypted format.
pub struct KeyshareStorageAdapter {
    storage: PermanentKeyStorage,
}

impl KeyshareStorageAdapter {
    /// Also deletes the stored keysets that [`PermanentKeyStorage::prune`] does not keep.
    pub async fn new(home_dir: PathBuf, encryption_key: AesKey128) -> anyhow::Result<Self> {
        let backend = LocalPermanentKeyStorageBackend::new(home_dir, &encryption_key).await?;
        let storage = PermanentKeyStorage::new(Box::new(backend)).await?;
        // Storing prunes the keysets, but earlier versions kept them all, and a failed deletion
        // leaves some behind.
        if let Err(err) = storage.prune().await {
            tracing::error!(?err, "failed to delete outdated permanent keyshares");
        }

        Ok(Self { storage })
    }
}

impl KeyShareRepository for KeyshareStorageAdapter {
    type Error = anyhow::Error;

    async fn store_keyshares(&self, key_shares: &[Keyshare]) -> Result<(), Self::Error> {
        let Some(first) = key_shares.first() else {
            anyhow::bail!("Cannot store empty keyshares");
        };
        let epoch_id = first.key_id.epoch_id;

        // PermanentKeyshareData::new validates consistency of keyshares
        let permanent_data = PermanentKeyshareData::new(epoch_id, key_shares.to_vec())?;
        self.storage.store(&permanent_data).await?;

        Ok(())
    }

    async fn load_keyshares(&self) -> Result<Vec<Keyshare>, Self::Error> {
        let data = self.storage.load().await?;

        match data {
            Some(permanent_data) => Ok(permanent_data.keyshares_vec()),
            None => Ok(vec![]),
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use mpc_node::keyshare::permanent::PermanentKeyStorageBackend;
    use mpc_node::keyshare::test_utils::{self, KeysetBuilder};
    use rand::SeedableRng;
    use std::path::Path;

    async fn open_test_storage(home_dir: &Path) -> KeyshareStorageAdapter {
        KeyshareStorageAdapter::new(
            home_dir.to_path_buf(),
            test_utils::test_local_encryption_key(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn new__should_delete_keysets_left_by_earlier_versions() {
        // Given
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let temp_dir = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp_dir.path()).await;
        let keysets: Vec<PermanentKeyshareData> = (0..3)
            .map(|epoch_id| {
                KeysetBuilder::new_populated(epoch_id, 1, &mut rng).permanent_key_data()
            })
            .collect();
        let identifiers: Vec<String> = keysets
            .iter()
            .map(|keyset| keyset.storage_identifier().to_string())
            .collect();
        for (keyset, identifier) in keysets.iter().zip(&identifiers) {
            backend
                .store(&serde_json::to_vec(keyset).unwrap(), identifier)
                .await
                .unwrap();
        }

        // When
        let _storage = open_test_storage(temp_dir.path()).await;

        // Then
        assert_eq!(
            test_utils::list_permanent_key_files(temp_dir.path()),
            identifiers[1..]
        );
    }

    #[tokio::test]
    async fn test_store_and_load_keyshares() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        // Given
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = open_test_storage(temp_dir.path()).await;
        let keyshares = vec![
            test_utils::generate_dummy_keyshare(1, 0, 1, &mut rng),
            test_utils::generate_dummy_keyshare(1, 1, 1, &mut rng),
        ];

        // When
        storage.store_keyshares(&keyshares).await.unwrap();

        // Then
        let loaded = storage.load_keyshares().await.unwrap();
        assert_eq!(loaded, keyshares);
    }

    #[tokio::test]
    async fn test_store_empty_keyshares_fails() {
        // Given
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = open_test_storage(temp_dir.path()).await;

        // When
        let result = storage.store_keyshares(&[]).await;

        // Then
        let err = result.expect_err("Storing empty keyshares should fail");
        assert!(err.to_string().contains("Cannot store empty keyshares"));
    }

    #[tokio::test]
    async fn test_store_inconsistent_epochs_fails() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        // Given
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = open_test_storage(temp_dir.path()).await;
        let keyshares = vec![
            test_utils::generate_dummy_keyshare(1, 0, 1, &mut rng),
            test_utils::generate_dummy_keyshare(2, 1, 1, &mut rng), // Different epoch!
        ];

        // When
        let result = storage.store_keyshares(&keyshares).await;

        // Then
        let error_msg = result
            .expect_err("Storing keyshares from different epochs should fail")
            .to_string();
        assert!(error_msg.contains("Inconsistent"));
    }

    #[tokio::test]
    async fn test_load_before_store_returns_empty() {
        // Given
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = open_test_storage(temp_dir.path()).await;

        // When
        let loaded = storage.load_keyshares().await.unwrap();

        // Then
        assert_eq!(loaded.len(), 0);
    }

    #[tokio::test]
    async fn test_cannot_downgrade_epoch() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        // Given
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = open_test_storage(temp_dir.path()).await;
        let keyshares1 = vec![test_utils::generate_dummy_keyshare(2, 0, 1, &mut rng)];
        storage.store_keyshares(&keyshares1).await.unwrap();

        // When
        let keyshares2 = vec![test_utils::generate_dummy_keyshare(1, 0, 1, &mut rng)];
        let result = storage.store_keyshares(&keyshares2).await;

        // Then
        let err = result.expect_err("Storing keyshares from an older epoch should fail");
        assert!(err.to_string().contains("older epoch"));
    }
}
