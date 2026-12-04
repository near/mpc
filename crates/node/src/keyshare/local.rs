use super::permanent::{PermanentKeyStorageBackend, StorageIdentifier};
use crate::config::AesKey128;
use crate::db;
use crate::durable_fs;
use crate::home_paths;
use aes_gcm::{Aes128Gcm, KeyInit};
use anyhow::Context;
use std::{collections::BTreeSet, path::PathBuf};

/// Stores the permanent keyshare in a local encrypted file.
pub struct LocalPermanentKeyStorageBackend {
    home_dir: PathBuf,
    permanent_key_dir: PathBuf,
    encryption_key: AesKey128,
}

impl LocalPermanentKeyStorageBackend {
    pub async fn new(home_dir: PathBuf, key: AesKey128) -> anyhow::Result<Self> {
        let permanent_key_dir = home_paths::permanent_keys_dir(&home_dir);
        tokio::fs::create_dir_all(&permanent_key_dir).await?;
        Ok(Self {
            home_dir,
            permanent_key_dir,
            encryption_key: key,
        })
    }
}

#[async_trait::async_trait]
impl PermanentKeyStorageBackend for LocalPermanentKeyStorageBackend {
    async fn load(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let keyfile = home_paths::permanent_key_link(&self.home_dir);
        if !keyfile.exists() {
            return Ok(None);
        }
        let data = tokio::fs::read(&keyfile)
            .await
            .context("Failed to read key file")?;
        let cipher = Aes128Gcm::new(self.encryption_key.as_bytes().into());
        let decrypted = db::decrypt(&cipher, &data).context("Failed to decrypt key file")?;
        Ok(Some(decrypted))
    }

    async fn store(&self, data: &[u8], identifier: StorageIdentifier) -> anyhow::Result<()> {
        let cipher = Aes128Gcm::new(self.encryption_key.as_bytes().into());
        let encrypted = db::encrypt(&cipher, data);
        // Write the new permanent keyshare to a separate file, and then point `key` at it, so
        // that `key` always holds either the old or the new keyshare.
        let keyfile_for_epoch = self.permanent_key_dir.join(identifier.to_string());

        // Replace `key` with a rename, never deleting it first: `load` treats a missing `key`
        // as no keyshare.
        let keyfile = home_paths::permanent_key_link(&self.home_dir);
        let keyfile_tmp = keyfile.with_added_extension("tmp");
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            // Written next to `key` and renamed in, so that the keys directory only ever holds
            // complete keysets and the next store overwrites what an interrupted one leaves
            durable_fs::write_file_durably(&keyfile_tmp, &encrypted)
                .context("Failed to write PermanentKeyshareData file")?;
            durable_fs::rename_durably(&keyfile_tmp, &keyfile_for_epoch)
                .context("Failed to rename PermanentKeyshareData file")?;
            std::fs::hard_link(&keyfile_for_epoch, &keyfile_tmp)
                .context("Failed to link PermanentKeyshareData file")?;
            durable_fs::rename_durably(&keyfile_tmp, &keyfile)
                .context("Failed to replace the key link")?;
            Ok(())
        })
        .await
        .context("keyshare store task failed")??;
        Ok(())
    }

    async fn list(&self) -> anyhow::Result<BTreeSet<StorageIdentifier>> {
        let context = "Failed to list the permanent keys directory";
        let mut entries = tokio::fs::read_dir(&self.permanent_key_dir)
            .await
            .context(context)?;
        let mut identifiers = BTreeSet::new();
        while let Some(entry) = entries.next_entry().await.context(context)? {
            let name = entry.file_name();
            identifiers.extend(name.to_str().and_then(StorageIdentifier::parse));
        }
        Ok(identifiers)
    }

    /// `key` is a hard link, so it keeps its data even if its file here is removed.
    async fn delete(&self, identifiers: BTreeSet<StorageIdentifier>) -> anyhow::Result<()> {
        let permanent_key_dir = self.permanent_key_dir.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            for identifier in identifiers {
                let path = permanent_key_dir.join(identifier.to_string());
                std::fs::remove_file(&path)
                    .with_context(|| format!("Failed to remove {path:?}"))?;
                tracing::info!(%identifier, "deleted permanent keyshares");
            }
            durable_fs::sync_dir(&permanent_key_dir)
                .context("Failed to sync the permanent keys directory")
        })
        .await
        .context("keyshare deletion task failed")?
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::keyshare::permanent::{PermanentKeyStorageBackend, StorageIdentifier};
    use crate::keyshare::test_utils;
    use mpc_primitives::EpochId;
    use rstest::rstest;
    use std::collections::BTreeSet;

    const OLDER: StorageIdentifier = StorageIdentifier::new(EpochId::new(1), 1);
    const LATEST: StorageIdentifier = StorageIdentifier::new(EpochId::new(2), 1);

    #[tokio::test]
    async fn test_local_keyshare_storage_backend() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        assert!(storage.load().await.unwrap().is_none());
        storage.store(b"123", OLDER).await.unwrap();
        assert_eq!(storage.load().await.unwrap().unwrap(), b"123");
        storage.store(b"456", LATEST).await.unwrap();
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
        assert!(std::fs::exists(dir.path().join(format!("permanent_keys/{OLDER}"))).unwrap());
    }

    #[rstest]
    #[case::key_link_temp_file("key.tmp".to_owned())]
    #[case::keyset_file(format!("permanent_keys/{LATEST}"))]
    #[tokio::test]
    async fn store__should_replace_a_file_left_by_an_interrupted_store(#[case] leftover: String) {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", OLDER).await.unwrap();
        std::fs::write(dir.path().join(leftover), b"stale").unwrap();

        // When
        storage.store(b"456", LATEST).await.unwrap();

        // Then
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
        assert_eq!(
            test_utils::list_permanent_keysets(dir.path()),
            [OLDER, LATEST]
        );
        assert!(!std::fs::exists(dir.path().join("key.tmp")).unwrap());
    }

    #[tokio::test]
    async fn store__should_not_write_through_a_key_link_left_by_an_interrupted_store() {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", OLDER).await.unwrap();
        let older_file = dir.path().join(format!("permanent_keys/{OLDER}"));
        let older_keyset = std::fs::read(&older_file).unwrap();
        std::fs::hard_link(&older_file, dir.path().join("key.tmp")).unwrap();

        // When
        storage.store(b"456", LATEST).await.unwrap();

        // Then
        assert_eq!(std::fs::read(&older_file).unwrap(), older_keyset);
    }

    #[tokio::test]
    async fn list__should_return_only_the_stored_identifiers() {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        let stored = [OLDER, LATEST];
        for identifier in stored {
            storage.store(b"123", identifier).await.unwrap();
        }
        std::fs::write(dir.path().join(format!("permanent_keys/{OLDER}.bak")), b"").unwrap();

        // When
        let identifiers = storage.list().await.unwrap();

        // Then
        assert_eq!(identifiers, BTreeSet::from(stored));
    }

    #[rstest]
    #[case::an_older_one(OLDER, LATEST)]
    #[case::the_latest(LATEST, OLDER)]
    #[tokio::test]
    async fn delete__should_remove_only_the_given_files_and_keep_the_latest_data(
        #[case] deleted: StorageIdentifier,
        #[case] kept: StorageIdentifier,
    ) {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", OLDER).await.unwrap();
        storage.store(b"456", LATEST).await.unwrap();

        // When
        storage.delete(BTreeSet::from([deleted])).await.unwrap();

        // Then
        assert_eq!(test_utils::list_permanent_keysets(dir.path()), [kept]);
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
    }
}
