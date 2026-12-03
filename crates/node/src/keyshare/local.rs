use super::permanent::PermanentKeyStorageBackend;
use crate::config::AesKey128;
use crate::db;
use crate::durable_fs;
use crate::home_paths;
use aes_gcm::{Aes128Gcm, KeyInit};
use anyhow::Context;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;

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

    async fn store(&self, data: &[u8], identifier: &str) -> anyhow::Result<()> {
        let cipher = Aes128Gcm::new(self.encryption_key.as_bytes().into());
        let encrypted = db::encrypt(&cipher, data);
        // Write the new permanent keyshare to a separate file, and then point `key` at it, so
        // that `key` always holds either the old or the new keyshare.
        let keyfile_for_epoch = self.permanent_key_dir.join(identifier);
        let mut file = tokio::fs::File::create_new(&keyfile_for_epoch)
            .await
            .context("Failed to create PermanentKeyshareData file")?;
        file.write_all(&encrypted)
            .await
            .context("Failed to write PermanentKeyshareData file")?;
        file.sync_all()
            .await
            .context("Failed to sync PermanentKeyshareData file")?;
        drop(file);

        // Replace `key` with a rename, never deleting it first: `load` treats a missing `key`
        // as no keyshare.
        let keyfile = home_paths::permanent_key_link(&self.home_dir);
        let keyfile_tmp = keyfile.with_added_extension("tmp");
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            durable_fs::sync_parent_dir(&keyfile_for_epoch)
                .context("Failed to sync the permanent keys directory")?;
            std::fs::remove_file(&keyfile_tmp).ok(); // left behind by an interrupted store
            std::fs::hard_link(&keyfile_for_epoch, &keyfile_tmp)
                .context("Failed to link PermanentKeyshareData file")?;
            durable_fs::rename_durably(&keyfile_tmp, &keyfile)
                .context("Failed to replace the key link")?;
            Ok(())
        })
        .await
        .context("key link task failed")??;
        Ok(())
    }

    async fn list(&self) -> anyhow::Result<Vec<String>> {
        let mut entries = tokio::fs::read_dir(&self.permanent_key_dir)
            .await
            .context("Failed to list the permanent keys directory")?;
        let mut identifiers = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .context("Failed to list the permanent keys directory")?
        {
            if let Ok(identifier) = entry.file_name().into_string() {
                identifiers.push(identifier);
            }
        }
        Ok(identifiers)
    }

    /// `key` is a hard link, so it keeps its data even if its file here is removed.
    async fn delete(&self, identifiers: &[String]) -> anyhow::Result<()> {
        let permanent_key_dir = self.permanent_key_dir.clone();
        let identifiers = identifiers.to_vec();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            for identifier in identifiers {
                let path = permanent_key_dir.join(identifier);
                std::fs::remove_file(&path)
                    .with_context(|| format!("Failed to remove {path:?}"))?;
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
    use crate::keyshare::permanent::PermanentKeyStorageBackend;
    use crate::keyshare::test_utils;
    use rstest::rstest;

    #[tokio::test]
    async fn test_local_keyshare_storage_backend() {
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        assert!(storage.load().await.unwrap().is_none());
        storage.store(b"123", "id1").await.unwrap();
        assert_eq!(storage.load().await.unwrap().unwrap(), b"123");
        storage.store(b"456", "id2").await.unwrap();
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
        assert!(std::fs::exists(dir.path().join("permanent_keys/id1")).unwrap());
    }

    #[tokio::test]
    async fn store__should_replace_key_link_even_with_stale_temp_link() {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", "id1").await.unwrap();
        std::fs::write(dir.path().join("key.tmp"), b"stale").unwrap();

        // When
        storage.store(b"456", "id2").await.unwrap();

        // Then
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
        assert!(!std::fs::exists(dir.path().join("key.tmp")).unwrap());
    }

    #[tokio::test]
    async fn list__should_return_the_stored_identifiers() {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", "id1").await.unwrap();
        storage.store(b"456", "id2").await.unwrap();

        // When
        let mut identifiers = storage.list().await.unwrap();

        // Then
        identifiers.sort();
        assert_eq!(identifiers, ["id1", "id2"]);
    }

    #[rstest]
    #[case::an_older_one(&["id1"], &["id2"])]
    #[case::the_latest(&["id2"], &["id1"])]
    #[tokio::test]
    async fn delete__should_remove_only_the_given_files_and_keep_the_latest_data(
        #[case] identifiers: &[&str],
        #[case] expected_files: &[&str],
    ) {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let storage = test_utils::open_test_permanent_backend(dir.path()).await;
        storage.store(b"123", "id1").await.unwrap();
        storage.store(b"456", "id2").await.unwrap();
        let identifiers: Vec<String> = identifiers.iter().map(ToString::to_string).collect();

        // When
        storage.delete(&identifiers).await.unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_key_files(dir.path()),
            expected_files
        );
        assert_eq!(storage.load().await.unwrap().unwrap(), b"456");
    }
}
