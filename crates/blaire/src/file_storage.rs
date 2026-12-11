//! File-based storage backend for Blaire: one JSON file per kind of record.

use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::traits::{StoreReports, TrackMpcNodes, WhitelistAccounts};
use crate::types::{
    AccountId, BlockHeight, MpcNode, ReportedData, StoredNodeReport, Timestamp, TlsKey, UserId,
    WhitelistedAccount,
};

const WHITELIST_FILE: &str = "whitelist.json";
const NODES_FILE: &str = "nodes.json";
const REPORTS_FILE: &str = "reports.json";
const LOCK_FILE: &str = ".lock";

/// Stores Blaire's data as JSON files in one directory.
///
/// Only one `FileStore` can use a directory at a time: `open` takes an exclusive
/// lock on `<dir>/.lock`, which is held until the store is dropped.
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
    lock: Mutex<()>,
    _dir_lock: File,
}

/// Everything that can go wrong while reading or writing the files.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored data is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the data directory is already in use by another store")]
    AlreadyInUse,
}

impl FileStore {
    /// Opens the store in dir, creating the directory if it does not exist.
    ///
    /// Fails with [`StoreError::AlreadyInUse`] if another store, in this process
    /// or another one, already has the directory open.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;

        let dir_lock = File::create(dir.join(LOCK_FILE))?;
        match dir_lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StoreError::AlreadyInUse),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }

        Ok(Self {
            dir,
            lock: Mutex::new(()),
            _dir_lock: dir_lock,
        })
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl WhitelistAccounts for FileStore {
    type Error = StoreError;

    fn add_account(
        &self,
        account_id: AccountId,
        added_by: UserId,
        added_at: Timestamp,
    ) -> Result<(), Self::Error> {
        let _guard = self.guard();
        let path = self.path(WHITELIST_FILE);
        let mut accounts: Vec<WhitelistedAccount> = read_json(&path)?;

        if accounts
            .iter()
            .any(|account| account.account_id == account_id)
        {
            return Ok(());
        }

        accounts.push(WhitelistedAccount {
            account_id,
            added_by,
            added_at,
        });
        write_json_atomic(&path, &accounts)
    }

    fn remove_account(&self, account_id: &AccountId) -> Result<(), Self::Error> {
        let _guard = self.guard();
        let path = self.path(WHITELIST_FILE);
        let mut accounts: Vec<WhitelistedAccount> = read_json(&path)?;

        accounts.retain(|account| &account.account_id != account_id);
        write_json_atomic(&path, &accounts)
    }

    fn is_whitelisted(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<WhitelistedAccount>, Self::Error> {
        let _guard = self.guard();
        let accounts: Vec<WhitelistedAccount> = read_json(&self.path(WHITELIST_FILE))?;
        Ok(accounts
            .into_iter()
            .find(|account| &account.account_id == account_id))
    }

    fn list_accounts(&self) -> Result<Vec<WhitelistedAccount>, Self::Error> {
        let _guard = self.guard();
        read_json(&self.path(WHITELIST_FILE))
    }
}

impl TrackMpcNodes for FileStore {
    type Error = StoreError;

    fn add_node(
        &self,
        account_id: AccountId,
        tls_key: TlsKey,
        block_height: BlockHeight,
        added_at: Timestamp,
    ) -> Result<(), Self::Error> {
        let _guard = self.guard();
        let path = self.path(NODES_FILE);
        let mut nodes: Vec<MpcNode> = read_json(&path)?;

        // A node is only stored once, so its first observed block height is kept.
        if nodes.iter().any(|node| node.tls_key == tls_key) {
            return Ok(());
        }

        nodes.push(MpcNode {
            account_id,
            tls_key,
            added_at,
            block_height,
        });
        write_json_atomic(&path, &nodes)
    }

    fn remove_node(&self, tls_key: &TlsKey) -> Result<(), Self::Error> {
        let _guard = self.guard();
        let path = self.path(NODES_FILE);
        let mut nodes: Vec<MpcNode> = read_json(&path)?;

        nodes.retain(|node| &node.tls_key != tls_key);
        write_json_atomic(&path, &nodes)
    }

    fn list_nodes(&self) -> Result<Vec<MpcNode>, Self::Error> {
        let _guard = self.guard();
        read_json(&self.path(NODES_FILE))
    }
}

impl StoreReports for FileStore {
    type Error = StoreError;

    fn add_report(
        &self,
        account_id: AccountId,
        tls_key: TlsKey,
        node_report: StoredNodeReport,
        received_at: Timestamp,
    ) -> Result<(), Self::Error> {
        let _guard = self.guard();
        let path = self.path(REPORTS_FILE);
        let mut reports: Vec<ReportedData> = read_json(&path)?;

        reports.push(ReportedData {
            account_id,
            tls_key,
            node_report,
            received_at,
        });
        write_json_atomic(&path, &reports)
    }

    fn latest_report(&self, tls_key: &TlsKey) -> Result<Option<ReportedData>, Self::Error> {
        let _guard = self.guard();
        let reports: Vec<ReportedData> = read_json(&self.path(REPORTS_FILE))?;

        // Reports are stored in arrival order, so the first match from the end is the latest.
        Ok(reports
            .into_iter()
            .rev()
            .find(|report| &report.tls_key == tls_key))
    }

    fn list_reports(
        &self,
        account_id: &AccountId,
        limit: u32,
    ) -> Result<Vec<ReportedData>, Self::Error> {
        let _guard = self.guard();
        let reports: Vec<ReportedData> = read_json(&self.path(REPORTS_FILE))?;

        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(reports
            .into_iter()
            .rev()
            .filter(|report| &report.account_id == account_id)
            .take(limit)
            .collect())
    }
}

// A missing file counts as empty, because nothing has been stored yet.
fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, StoreError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    Ok(serde_json::from_slice(&bytes)?)
}

// Writes a temporary file first and renames it, so a crash never leaves a half-written file.
fn write_json_atomic<T: Serialize>(path: &Path, records: &[T]) -> Result<(), StoreError> {
    let mut content = serde_json::to_vec_pretty(records)?;
    content.push(b'\n');

    let tmp = path.with_extension("json.tmp");
    let mut file = File::create(&tmp)?;
    file.write_all(&content)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use blaire_interface::{NodeReport, RedactedForeignChainsConfig, Version};
    use std::assert_matches;
    use tempfile::TempDir;

    /// A store in a fresh temporary directory. The `TempDir` must be kept alive:
    /// dropping it deletes the directory.
    fn empty_store() -> (TempDir, FileStore) {
        let dir = tempfile::tempdir().expect("temp dir is created");
        let store = FileStore::open(dir.path()).expect("store opens");
        (dir, store)
    }

    fn account(name: &str) -> AccountId {
        name.parse().expect("valid account id")
    }

    fn tls_key(byte: u8) -> TlsKey {
        TlsKey::from([byte; 32])
    }

    fn report(version: &str) -> StoredNodeReport {
        StoredNodeReport::try_from(NodeReport {
            version: Version(version.to_string()),
            redacted_config: RedactedForeignChainsConfig::default(),
        })
        .expect("report converts to JSON")
    }

    fn version_of(report: &ReportedData) -> &str {
        report.node_report.0["version"]
            .as_str()
            .expect("stored report has a version")
    }

    #[test]
    fn list_accounts__should_return_accounts_added_before_reopen() {
        // Given
        let (dir, store) = empty_store();
        store
            .add_account(account("alice.near"), UserId(1), Timestamp(1_700_000_000))
            .expect("account is added");

        // When
        drop(store);
        let reopened = FileStore::open(dir.path()).expect("store reopens");

        // Then
        let accounts = reopened.list_accounts().expect("accounts are listed");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].account_id, account("alice.near"));
    }

    #[test]
    fn remove_account__should_make_is_whitelisted_return_none() {
        // Given
        let (_dir, store) = empty_store();
        store
            .add_account(account("alice.near"), UserId(1), Timestamp(1_700_000_000))
            .expect("account is added");

        //When
        store
            .remove_account(&account("alice.near"))
            .expect("account is removed");

        //Then
        let found = store
            .is_whitelisted(&account("alice.near"))
            .expect("lookup works");
        assert_eq!(found, None);
    }

    #[test]
    fn add_node__should_keep_first_entry_for_known_tls_key() {
        // Given
        let (_dir, store) = empty_store();
        store
            .add_node(
                account("alice.near"),
                tls_key(1),
                BlockHeight::new(100),
                Timestamp(1),
            )
            .expect("node is added");

        // When
        store
            .add_node(
                account("alice.near"),
                tls_key(1),
                BlockHeight::new(200),
                Timestamp(2),
            )
            .expect("second add succeeds");

        // Then
        let nodes = store.list_nodes().expect("nodes are listed");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].block_height, BlockHeight::new(100));
        assert_eq!(nodes[0].added_at, Timestamp(1));
    }

    #[test]
    fn remove_node__should_drop_only_matching_tls_key() {
        // Given
        let (_dir, store) = empty_store();
        for key in [1, 2] {
            store
                .add_node(
                    account("alice.near"),
                    tls_key(key),
                    BlockHeight::new(100),
                    Timestamp(1),
                )
                .expect("node is added");
        }

        // When
        store.remove_node(&tls_key(1)).expect("node is removed");

        // Then
        let nodes = store.list_nodes().expect("nodes are listed");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].tls_key, tls_key(2));
    }

    #[test]
    fn latest_report__should_return_most_recently_added_report_for_tls_key() {
        // Given
        let (_dir, store) = empty_store();
        let reports = [
            (tls_key(1), "1.0.0"),
            (tls_key(1), "2.0.0"),
            (tls_key(2), "3.0.0"),
        ];
        for (received_at, (key, version)) in (1..).zip(reports) {
            store
                .add_report(
                    account("alice.near"),
                    key,
                    report(version),
                    Timestamp(received_at),
                )
                .expect("report is added");
        }

        // When
        let latest = store
            .latest_report(&tls_key(1))
            .expect("lookup works")
            .expect("node has a report");

        // Then
        assert_eq!(version_of(&latest), "2.0.0");
        assert_eq!(latest.received_at, Timestamp(2));
    }

    #[test]
    fn list_reports__should_return_newest_first_for_account_up_to_limit() {
        // Given
        let (_dir, store) = empty_store();
        let reports = [
            ("alice.near", "1.0.0"),
            ("alice.near", "2.0.0"),
            ("alice.near", "3.0.0"),
            ("bob.near", "4.0.0"),
        ];
        for (received_at, (name, version)) in (1..).zip(reports) {
            store
                .add_report(
                    account(name),
                    tls_key(1),
                    report(version),
                    Timestamp(received_at),
                )
                .expect("report is added");
        }

        // When
        let history = store
            .list_reports(&account("alice.near"), 2)
            .expect("history is listed");

        // Then
        let versions: Vec<&str> = history.iter().map(version_of).collect();
        assert_eq!(versions, vec!["3.0.0", "2.0.0"]);
    }

    #[test]
    fn list_methods__should_return_empty_when_files_do_not_exist() {
        // Given
        let (_dir, store) = empty_store();

        // When
        let accounts = store.list_accounts().expect("accounts are listed");
        let nodes = store.list_nodes().expect("nodes are listed");
        let reports = store
            .list_reports(&account("alice.near"), 10)
            .expect("reports are listed");
        let latest = store.latest_report(&tls_key(1)).expect("lookup works");

        // Then
        assert!(accounts.is_empty());
        assert!(nodes.is_empty());
        assert!(reports.is_empty());
        assert!(latest.is_none());
    }

    #[test]
    fn open__should_fail_when_directory_is_already_in_use() {
        // Given
        let (dir, _store) = empty_store();

        // When
        let second = FileStore::open(dir.path());

        // Then
        assert_matches!(second, Err(StoreError::AlreadyInUse));
    }

    #[test]
    fn whitelist_file_layout__should_not_change() {
        // Given
        let (dir, store) = empty_store();

        // When
        store
            .add_account(account("alice.near"), UserId(1), Timestamp(1_700_000_000))
            .expect("account is added");
        store
            .add_account(account("bob.near"), UserId(2), Timestamp(1_700_000_500))
            .expect("account is added");

        // Then
        let file = fs::read_to_string(dir.path().join(WHITELIST_FILE)).expect("file exists");
        insta::assert_snapshot!(file);
    }

    #[test]
    fn nodes_file_layout__should_not_change() {
        // Given
        let (dir, store) = empty_store();

        // When
        store
            .add_node(
                account("alice.near"),
                tls_key(1),
                BlockHeight::new(100),
                Timestamp(1_700_000_000),
            )
            .expect("node is added");

        // Then
        let file = fs::read_to_string(dir.path().join(NODES_FILE)).expect("file exists");
        insta::assert_snapshot!(file);
    }

    #[test]
    fn reports_file_layout__should_not_change() {
        // Given
        let (dir, store) = empty_store();

        // When
        store
            .add_report(
                account("alice.near"),
                tls_key(1),
                report("3.18.0"),
                Timestamp(1_700_000_000),
            )
            .expect("report is added");

        // Then
        let file = fs::read_to_string(dir.path().join(REPORTS_FILE)).expect("file exists");
        let content: serde_json::Value = serde_json::from_str(&file).expect("file is valid JSON");
        insta::with_settings!({ sort_maps => true }, {
            insta::assert_json_snapshot!(content);
        });
    }
}
