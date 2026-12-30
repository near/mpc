use crate::config::AesKey128;
use aes_gcm::aead::{Aead, Generate, Nonce};
use aes_gcm::{Aes128Gcm, AesGcm, KeyInit};
use rocksdb::IteratorMode;
use std::collections::BTreeSet;
use std::fmt::Display;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub const EPOCH_ID_KEY: &[u8] = b"EPOCH_ID";

/// Key-value store that encrypts all values with AES-GCM.
/// The keys of the key-value store are NOT encrypted.
pub struct SecretDB {
    db: rocksdb::DB,
    cipher: Aes128Gcm,
    write_failed: CancellationToken,
}

impl std::fmt::Debug for SecretDB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretDB").finish_non_exhaustive()
    }
}

/// Each DBCol corresponds to a column family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DBCol {
    /// Per-`t` triple column: keys are `[t as u64 BE][borsh(UniqueId)]`. A
    /// triple is stored under the threshold it was generated with so that
    /// signing can draw from a store of matching `t`.
    TripleV2,
    SignRequest,
    CKDRequest,
    VerifyForeignTxRequest,
    EpochData,
}

impl DBCol {
    fn as_str(&self) -> &'static str {
        match self {
            DBCol::TripleV2 => "triple_v2",
            DBCol::SignRequest => "sign_request",
            DBCol::CKDRequest => "ckd_request",
            DBCol::VerifyForeignTxRequest => "verify_foreign_tx_request",
            DBCol::EpochData => "epoch_id",
        }
    }

    fn all() -> [DBCol; 5] {
        [
            DBCol::TripleV2,
            DBCol::SignRequest,
            DBCol::CKDRequest,
            DBCol::VerifyForeignTxRequest,
            DBCol::EpochData,
        ]
    }
}

impl Display for DBCol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Encrypts a single value with AES-GCM. This encryption is randomized.
pub fn encrypt(cipher: &Aes128Gcm, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let nonce = Nonce::<Aes128Gcm>::generate();
    let ciphertext = cipher.encrypt(&nonce, plaintext)?;
    Ok([nonce.as_ref(), ciphertext.as_slice()].concat())
}

/// Decrypts a single value with AES-GCM.
pub fn decrypt(cipher: &Aes128Gcm, ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    const NONCE_LEN: usize = 12; // dictated by the aes-gcm library.
    if ciphertext.len() < NONCE_LEN {
        return Err(anyhow::anyhow!("ciphertext is too short"));
    }
    let nonce = Nonce::<Aes128Gcm>::try_from(&ciphertext[..NONCE_LEN])
        .map_err(|_| anyhow::anyhow!("invalid nonce length"))?;
    let ciphertext = &ciphertext[NONCE_LEN..];
    let data = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("decryption failed"))?;
    Ok(data)
}

#[cfg(test)]
impl SecretDB {
    /// Opens the database at `path` with the shared test key.
    pub fn new_for_test(path: &Path) -> Arc<Self> {
        let key = crate::keyshare::test_utils::test_local_encryption_key();
        Self::new(path, &key).unwrap()
    }
}

impl SecretDB {
    pub fn new(path: &Path, encryption_key: &AesKey128) -> anyhow::Result<Arc<Self>> {
        let cipher = AesGcm::new(encryption_key.as_bytes().into());
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        // Open with the union of known and on-disk column families so that
        // downgrading to an older binary (which knows fewer CFs) doesn't fail.
        let known_cfs: BTreeSet<String> = DBCol::all()
            .iter()
            .map(|col| col.as_str().to_string())
            .collect();
        let on_disk_cfs: BTreeSet<String> = rocksdb::DB::list_cf(&options, path)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let all_cfs: Vec<&String> = known_cfs.union(&on_disk_cfs).collect();
        let db = rocksdb::DB::open_cf(&options, path, &all_cfs)?;

        Ok(Self {
            db,
            cipher,
            write_failed: CancellationToken::new(),
        }
        .into())
    }

    /// Cancelled once any write fails.
    pub fn write_failed(&self) -> CancellationToken {
        self.write_failed.clone()
    }

    fn cf_handle(&self, cf: DBCol) -> anyhow::Result<rocksdb::ColumnFamilyRef<'_>> {
        self.db
            .cf_handle(cf.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing column family: {cf}"))
    }

    /// Gets the specified value from the database.
    /// The value is decrypted before being returned.
    pub fn get(&self, col: DBCol, key: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        let value = self.db.get_cf(&self.cf_handle(col)?, key)?;
        value.map(|v| decrypt(&self.cipher, &v)).transpose()
    }

    /// Returns the undecrypted ciphertext, for testing.
    #[cfg(test)]
    pub fn get_ciphertext(&self, col: DBCol, key: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.db.get_cf(&self.cf_handle(col)?, key)?)
    }

    /// Returns an iterator for all values in the given range.
    /// The values are decrypted before being returned.
    pub fn iter_range(
        &self,
        col: DBCol,
        start: &[u8],
        end: &[u8],
    ) -> impl Iterator<Item = anyhow::Result<(Box<[u8]>, Vec<u8>)>> + '_ + use<'_> {
        let cf = match self.cf_handle(col) {
            Ok(cf) => cf,
            Err(err) => return itertools::Either::Left(std::iter::once(Err(err))),
        };
        let iter_mode = rocksdb::IteratorMode::From(start, rocksdb::Direction::Forward);
        let mut iter_opt = rocksdb::ReadOptions::default();
        iter_opt.set_iterate_upper_bound(end);
        let iter = self.db.iterator_cf_opt(&cf, iter_opt, iter_mode);
        itertools::Either::Right(iter.map(move |result| {
            let (key, value) = result?;
            let value = decrypt(&self.cipher, &value)?;
            anyhow::Ok((key, value))
        }))
    }

    pub fn update(self: &Arc<Self>) -> SecretDBUpdate {
        SecretDBUpdate {
            db: self.clone(),
            batch: rocksdb::WriteBatch::default(),
        }
    }

    /// Returns ranges of keys in a given column family.
    ///
    /// In other words, returns the smallest and largest key in the column.  If
    /// the column is empty, returns `None`.
    fn get_cf_key_range(
        &self,
        col: DBCol,
    ) -> anyhow::Result<Option<std::ops::RangeInclusive<Box<[u8]>>>> {
        let mut iter = self
            .db
            .iterator_cf(&self.cf_handle(col)?, IteratorMode::Start);
        let start = iter.next().transpose()?;
        iter.set_mode(IteratorMode::End);
        let end = iter.next().transpose()?;
        Ok(start.zip(end).map(|(s, e)| s.0..=e.0))
    }
}

pub struct SecretDBUpdate {
    db: Arc<SecretDB>,
    batch: rocksdb::WriteBatch,
}

impl SecretDBUpdate {
    /// Puts a key-value pair into the database, overwriting if the key
    /// already exists. Encrypts the value before persisting it.
    pub fn put(&mut self, col: DBCol, key: &[u8], value: &[u8]) -> anyhow::Result<()> {
        let value = encrypt(&self.db.cipher, value)?;
        self.batch.put_cf(&self.db.cf_handle(col)?, key, &value);
        Ok(())
    }

    pub fn delete(&mut self, col: DBCol, key: &[u8]) -> anyhow::Result<()> {
        self.batch.delete_cf(&self.db.cf_handle(col)?, key);
        Ok(())
    }

    pub fn delete_all(&mut self, col: DBCol) -> anyhow::Result<()> {
        let range = self.db.get_cf_key_range(col)?;
        if let Some(range) = range {
            let cf = self.db.cf_handle(col)?;
            self.batch.delete_range_cf(&cf, range.start(), range.end());
            self.batch.delete_cf(&cf, range.end());
        }
        Ok(())
    }

    pub fn commit(self) -> anyhow::Result<()> {
        self.db.db.write(self.batch).inspect_err(|err| {
            tracing::error!(?err, "database write failed");
            self.db.write_failed.cancel();
        })?;
        Ok(())
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::keyshare::test_utils;
    use std::assert_matches;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [1; 16];
        let cipher = AesGcm::new(&key.into());
        let plaintext = b"hello world";
        let ciphertext = encrypt(&cipher, plaintext).unwrap();
        let decrypted = decrypt(&cipher, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
        for i in 0..ciphertext.len() {
            let mut corrupted = ciphertext.clone();
            corrupted[i] ^= 1;
            let _ =
                decrypt(&cipher, &corrupted).expect_err("Corrupted ciphertext should not decrypt");
        }
        let incorrect_key = [2; 16];
        let cipher = AesGcm::new(&incorrect_key.into());
        let _ =
            decrypt(&cipher, &ciphertext).expect_err("Incorrect key should not decrypt ciphertext");
    }

    #[test]
    fn test_db() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let db = SecretDB::new_for_test(dir.path());
        let mut update = db.update();
        update.put(DBCol::SignRequest, b"key", b"value")?;
        update.put(DBCol::TripleV2, b"triple1", b"tripledata")?;
        update.put(
            DBCol::TripleV2,
            b"triple2",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )?;
        update.put(DBCol::TripleV2, b"triple3", b"")?;
        update.commit()?;
        assert_eq!(db.get(DBCol::SignRequest, b"key")?.unwrap(), b"value");
        assert_eq!(db.get(DBCol::TripleV2, b"triple1")?.unwrap(), b"tripledata");
        assert_eq!(
            db.get(DBCol::TripleV2, b"triple2")?.unwrap(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(db.get(DBCol::TripleV2, b"triple3")?.unwrap(), b"");

        let mut iter = db.iter_range(DBCol::TripleV2, b"triple1", b"triple3");
        assert_eq!(
            iter.next().unwrap().unwrap(),
            (
                b"triple1".to_vec().into_boxed_slice(),
                b"tripledata".to_vec()
            )
        );
        assert_eq!(
            iter.next().unwrap().unwrap(),
            (
                b"triple2".to_vec().into_boxed_slice(),
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec()
            )
        );
        let mut update = db.update();
        update.delete(DBCol::TripleV2, b"triple1").unwrap();
        update.commit()?;
        assert_eq!(db.get(DBCol::TripleV2, b"triple1")?, None);

        // Sanity check that the DB does encrypt the value.
        assert!(
            !db.get_ciphertext(DBCol::TripleV2, b"triple2")
                .unwrap()
                .unwrap()
                .is_ascii()
        );

        Ok(())
    }

    #[test]
    fn secret_db__should_be_able_to_open_db_with_unknown_column_families() {
        // Given
        let dir = tempfile::tempdir().expect("tempdir should be created");
        {
            let mut options = rocksdb::Options::default();
            options.create_if_missing(true);
            options.create_missing_column_families(true);
            let cfs = ["triple", "presignature", "sign_request", "future_cf"];
            let _db = rocksdb::DB::open_cf(&options, dir.path(), cfs).expect("db should open");
        }

        // When
        let result = SecretDB::new(dir.path(), &test_utils::test_local_encryption_key());

        // Then
        assert_matches!(result, Ok(_));
    }
}
