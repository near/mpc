use super::Keyshare;
use anyhow::Context;
use mpc_primitives::{EpochId, domain::DomainId};
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The single object we persist to permanent key storage.
/// Corresponds to a Keyset in the contract side (i.e. one keyshare per domain).
///
/// Keyshares are stored in a `NonEmptyBTreeMap<DomainId, Keyshare>`, which enforces
/// ordering by [`DomainId`], uniqueness, and non-emptiness at the type level.
///
/// Serialization format is backwards-compatible: keyshares are serialized as a
/// JSON array (`Vec<Keyshare>`) and deserialized from the same format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    try_from = "PermanentKeyshareDataSerde",
    into = "PermanentKeyshareDataSerde"
)]
pub struct PermanentKeyshareData {
    epoch_id: EpochId,
    keyshares: NonEmptyBTreeMap<DomainId, Keyshare>,
}

/// Serde helper for backwards-compatible serialization/deserialization.
/// Persisted data stores keyshares as a JSON array (`Vec<Keyshare>`).
#[derive(Serialize, Deserialize)]
struct PermanentKeyshareDataSerde {
    epoch_id: EpochId,
    keyshares: Vec<Keyshare>,
}

impl TryFrom<PermanentKeyshareDataSerde> for PermanentKeyshareData {
    type Error = anyhow::Error;

    fn try_from(serde_repr: PermanentKeyshareDataSerde) -> Result<Self, Self::Error> {
        Self::new(serde_repr.epoch_id, serde_repr.keyshares)
    }
}

impl From<PermanentKeyshareData> for PermanentKeyshareDataSerde {
    fn from(data: PermanentKeyshareData) -> Self {
        let keyshares: BTreeMap<DomainId, Keyshare> = data.keyshares.into();
        PermanentKeyshareDataSerde {
            epoch_id: data.epoch_id,
            keyshares: keyshares.into_values().collect(),
        }
    }
}

impl PermanentKeyshareData {
    pub fn epoch_id(&self) -> EpochId {
        self.epoch_id
    }

    pub fn keyshares(&self) -> &BTreeMap<DomainId, Keyshare> {
        &self.keyshares
    }

    pub fn keyshares_vec(&self) -> Vec<Keyshare> {
        self.keyshares.values().cloned().collect()
    }

    pub fn keyshare_by_domain_id(&self, domain_id: DomainId) -> Option<&Keyshare> {
        self.keyshares.get(&domain_id)
    }

    pub fn new(epoch_id: EpochId, keyshares: Vec<Keyshare>) -> anyhow::Result<Self> {
        let mut map = BTreeMap::new();
        for keyshare in keyshares {
            if keyshare.key_id.epoch_id != epoch_id {
                anyhow::bail!(
                    "Inconsistent epoch id. Keyshare has epoch id {}, but expected {}",
                    keyshare.key_id.epoch_id,
                    epoch_id
                );
            }
            let domain_id = keyshare.key_id.domain_id;
            if map.insert(domain_id, keyshare).is_some() {
                anyhow::bail!("Duplicate domain_id {:?} in keyshares", domain_id);
            }
        }
        let keyshares = map
            .try_into()
            .map_err(|_| anyhow::anyhow!("Keyshares must not be empty"))?;
        Ok(PermanentKeyshareData {
            epoch_id,
            keyshares,
        })
    }

    /// The identifier under which [`PermanentKeyStorage`] stores this keyset.
    pub fn storage_identifier(&self) -> StorageIdentifier {
        StorageIdentifier::new(self.epoch_id, self.keyshares().len())
    }
}

/// Backend for storing the permanent keyshare data.
#[async_trait::async_trait]
pub trait PermanentKeyStorageBackend: Send + Sync {
    /// Loads the latest stored data; or None if no data was ever stored.
    async fn load(&self) -> anyhow::Result<Option<Vec<u8>>>;
    /// Stores the data, making it the latest. The local backend writes the data to a file named
    /// after `identifier` and then points the main file at it.
    async fn store(&self, data: &[u8], identifier: &str) -> anyhow::Result<()>;
    /// Lists the identifiers that data is stored under, in no particular order.
    async fn list(&self) -> anyhow::Result<Vec<String>>;
    /// Deletes the data stored under `identifiers`. Never changes what [`Self::load`] returns.
    async fn delete(&self, identifiers: &[String]) -> anyhow::Result<()>;
}

/// Manages permanent keyshares. These are the keyshares we see from the Running state.
/// When we generate or reshare a key, that key goes into temporary key storage first,
/// and only when we transition to Running do we move it to permanent key storage.
///
/// Keysets older than the latest one are deleted, since a share of an earlier epoch still counts
/// towards reconstructing the key. The exception is the newest keyset of an earlier epoch, kept
/// as a fallback should the keys of the latest epoch prove unusable.
pub struct PermanentKeyStorage {
    backend: Box<dyn PermanentKeyStorageBackend>,
}

impl PermanentKeyStorage {
    pub async fn new(backend: Box<dyn PermanentKeyStorageBackend>) -> anyhow::Result<Self> {
        let storage = Self { backend };
        // Fails at startup, not at the first key use, on keyshares that cannot be decrypted or parsed.
        storage
            .load()
            .await
            .context("Loading the existing permanent keyshares")?;
        Ok(storage)
    }

    pub async fn load(&self) -> anyhow::Result<Option<PermanentKeyshareData>> {
        let data = self.backend.load().await?.map(Zeroizing::new);
        Ok(data.map(|data| serde_json::from_slice(&data)).transpose()?)
    }

    /// Deletes the keysets older than the stored one, except the newest one of an earlier epoch.
    /// Deletes nothing when no keyset is stored.
    pub async fn prune(&self) -> anyhow::Result<()> {
        // Without a stored keyset, the files may be the only copies left.
        let Some(stored) = self.load().await? else {
            return Ok(());
        };
        self.delete_outdated(stored.storage_identifier()).await
    }

    async fn delete_outdated(&self, current: StorageIdentifier) -> anyhow::Result<()> {
        let stored = self.backend.list().await?;
        self.backend
            .delete(&identifiers_to_delete(current, &stored))
            .await
    }

    /// Attempts to store the given [`PermanentKeyshareData`] in persistent storage,
    /// replacing existing data only if the new keyset is considered valid.
    ///
    /// The keysets stored before it are deleted, except the newest one of an earlier epoch, so
    /// only call this with the keyset the contract is Running in, or Resharing from.
    ///
    /// Validation is performed against the latest stored keyset to prevent
    /// accidental downgrades or mismatches.
    ///
    /// # Validation rules
    /// The new keyset is **rejected** for any of the following reasons:
    /// - It has a **lower epoch id** than the existing keyset.
    /// - It does not contain keshares for existing domains and public keys.
    /// - If has the **same epoch id** as the existing keyset, but **does not** extend the keyset.
    ///
    /// # Errors
    /// Returns an [`anyhow::Error`] if validation fails or if persistence fails.
    ///
    /// # Returns
    /// * `Ok(())` if the keyset was successfully stored.
    /// * `Err(anyhow::Error)` otherwise.
    pub async fn store(&self, keyshare_data: &PermanentKeyshareData) -> anyhow::Result<()> {
        let existing = self.load().await.context("Checking existing keyshare")?;
        if let Some(existing) = existing {
            let existing_keyset_is_more_recent =
                existing.epoch_id().get() > keyshare_data.epoch_id().get();
            if existing_keyset_is_more_recent {
                anyhow::bail!(
                    "Refusing to overwrite existing permanent keyshares of epoch {} with new permanent keyshares of older epoch {}",
                    existing.epoch_id().get(),
                    keyshare_data.epoch_id().get(),
                );
            }
            let existing_keset_has_more_domains =
                existing.keyshares().len() > keyshare_data.keyshares().len();
            if existing_keset_has_more_domains {
                anyhow::bail!(
                    "Refusing to overwrite existing permanent keyshares for {} domains with new permanent keyshares for fewer domains {}",
                    existing.keyshares().len(),
                    keyshare_data.keyshares().len()
                );
            }
            let is_same_epoch_id = existing.epoch_id().get() == keyshare_data.epoch_id().get();
            let does_not_extend_keyset =
                existing.keyshares().len() >= keyshare_data.keyshares().len();
            if is_same_epoch_id && does_not_extend_keyset {
                anyhow::bail!(
                    "Refusing to overwrite existing permanent keyshares of epoch {} with new permanent keyshares of same epoch but equal number of domains",
                    existing.epoch_id().get(),
                );
            }
            for (domain_id, existing_keyshare) in existing.keyshares() {
                let Some(new_keyshare) = keyshare_data.keyshares().get(domain_id) else {
                    anyhow::bail!(
                        "Refusing to overwrite existing permanent keyshare for domain id {:?} with new permanent keyshares missing that domain",
                        existing_keyshare.key_id,
                    );
                };

                let key_ids_match = existing_keyshare.key_id == new_keyshare.key_id;
                if is_same_epoch_id && !key_ids_match {
                    anyhow::bail!(
                        "Refusing to overwrite existing permanent keyshare of key id {:?} with new permanent keyshare of different key id {:?} for the same epoch.",
                        existing_keyshare.key_id,
                        new_keyshare.key_id
                    );
                }

                let public_keys_match =
                    existing_keyshare.public_key()? == new_keyshare.public_key()?;
                if !public_keys_match {
                    anyhow::bail!(
                        "Refusing to overwrite existing permanent keyshare of key id {:?} with new permanent keyshare of same domin id  {:?} but different public key.\
                            Existing public key: {:?}, new public key: {:?}",
                        existing_keyshare.key_id,
                        new_keyshare.key_id,
                        existing_keyshare.public_key(),
                        new_keyshare.public_key()
                    );
                }
            }
        }
        let identifier = keyshare_data.storage_identifier();
        self.backend
            .store(
                &super::to_json_zeroizing(keyshare_data)?,
                &identifier.to_string(),
            )
            .await?;
        // The new keyset is stored either way, so a failed deletion does not fail the store.
        if let Err(err) = self.delete_outdated(identifier).await {
            tracing::error!(?err, "failed to delete outdated permanent keyshares");
        }
        Ok(())
    }
}

/// Returns the identifiers in `stored` of the keysets older than `current`, except the newest one
/// of an earlier epoch.
///
/// Never returns a newer keyset, nor an identifier that [`StorageIdentifier`] does not write, so
/// that no keyset is lost when `current` is not the latest one.
fn identifiers_to_delete(current: StorageIdentifier, stored: &[String]) -> Vec<String> {
    let older: Vec<StorageIdentifier> = stored
        .iter()
        .filter_map(|identifier| StorageIdentifier::parse(identifier))
        .filter(|identifier| *identifier < current)
        .collect();
    let previous = older
        .iter()
        .filter(|identifier| identifier.epoch_id < current.epoch_id)
        .max();
    older
        .iter()
        .filter(|identifier| Some(*identifier) != previous)
        .map(|identifier| identifier.to_string())
        .collect()
}

/// Identifier under which [`PermanentKeyStorage`] stores a keyset. Orders keysets by age, since
/// a keyset only ever gains domains within an epoch.
#[derive(PartialEq, Eq, PartialOrd, Ord, derive_more::Display)]
#[display("epoch_{epoch_id}_with_{num_domains}_domains")]
pub struct StorageIdentifier {
    epoch_id: EpochId,
    num_domains: usize,
}

impl StorageIdentifier {
    pub(crate) fn new(epoch_id: EpochId, num_domains: usize) -> Self {
        Self {
            epoch_id,
            num_domains,
        }
    }

    /// Parses exactly the identifiers that [`std::fmt::Display`] writes.
    fn parse(identifier: &str) -> Option<Self> {
        let (epoch_id, num_domains) = identifier
            .strip_prefix("epoch_")?
            .strip_suffix("_domains")?
            .split_once("_with_")?;
        let parsed = Self::new(
            EpochId::new(epoch_id.parse().ok()?),
            num_domains.parse().ok()?,
        );
        // Rejects forms such as `epoch_01_...` that name the same keyset as another file.
        (parsed.to_string() == identifier).then_some(parsed)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{PermanentKeyshareData, StorageIdentifier};
    use crate::home_paths;
    use crate::keyshare::Keyshare;
    use crate::keyshare::permanent::{PermanentKeyStorage, PermanentKeyStorageBackend};
    use crate::keyshare::test_utils::{self, KeysetBuilder};
    use k256::{AffinePoint, Scalar};
    use mpc_primitives::EpochId;
    use rand::SeedableRng as _;
    use rand::rngs::StdRng;
    use rstest::rstest;

    #[tokio::test]
    async fn test_load_store() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let storage = PermanentKeyStorage::new(Box::new(backend)).await.unwrap();
        assert!(storage.load().await.unwrap().is_none());

        let (key_1, key_1_alternate) = test_utils::generate_dummy_keyshares(1, 0, 1, &mut rng);
        let (key_2, key_2_alternate) = test_utils::generate_dummy_keyshares(1, 2, 4, &mut rng);
        let keys = vec![key_1.clone(), key_2];
        let permanent_keyshare = PermanentKeyshareData::new(EpochId::new(1), keys.clone()).unwrap();

        storage.store(&permanent_keyshare).await.unwrap();
        let loaded = storage.load().await.unwrap().unwrap();
        assert_eq!(loaded, permanent_keyshare);

        // Cannot store the same permanent keyshare twice.
        let _ = storage
            .store(&permanent_keyshare)
            .await
            .expect_err("Storing duplicate permanent keyshare should fail");
        // Cannot store current epoch with fewer domains.
        let keys = vec![key_1];
        let permanent_keyshare = KeysetBuilder::from_keyshares(1, &keys).permanent_key_data();
        let _ = storage
            .store(&permanent_keyshare)
            .await
            .expect_err("Storing fewer domains for current epoch should fail");
        // Cannot store older epoch than current.
        let keys = vec![
            Keyshare {
                key_id: test_utils::make_key_id(0, 0, 1),
                data: key_1_alternate.data.clone(),
            },
            Keyshare {
                key_id: test_utils::make_key_id(0, 2, 4),
                data: key_2_alternate.data.clone(),
            },
        ];
        let permanent_keyshare = KeysetBuilder::from_keyshares(0, &keys).permanent_key_data();
        let _ = storage
            .store(&permanent_keyshare)
            .await
            .expect_err("Storing an older epoch should fail");

        // Can store newer epoch than current.
        let keys = vec![
            Keyshare {
                key_id: test_utils::make_key_id(2, 0, 8),
                data: key_1_alternate.data.clone(),
            },
            Keyshare {
                key_id: test_utils::make_key_id(2, 2, 10),
                data: key_2_alternate.data.clone(),
            },
        ];

        let permanent_keyshare = KeysetBuilder::from_keyshares(2, &keys).permanent_key_data();
        storage.store(&permanent_keyshare).await.unwrap();
        let loaded = storage.load().await.unwrap().unwrap();
        assert_eq!(loaded, permanent_keyshare);

        // Can store current epoch with more domains.
        let mut keys = keys;
        keys.extend(vec![test_utils::generate_dummy_keyshare(2, 3, 5, &mut rng)]);
        let permanent_keyshare = KeysetBuilder::from_keyshares(2, &keys).permanent_key_data();
        storage.store(&permanent_keyshare).await.unwrap();
        let loaded = storage.load().await.unwrap().unwrap();
        assert_eq!(loaded, permanent_keyshare);
    }

    #[tokio::test]
    async fn permanent_key_storage_new__should_fail_on_legacy_keyshare_format() {
        // Given
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let legacy_keyshare = serde_json::json!({
            "epoch": 1,
            "private_share": Scalar::ONE,
            "public_key": AffinePoint::GENERATOR,
        });
        backend
            .store(&serde_json::to_vec(&legacy_keyshare).unwrap(), "legacy")
            .await
            .unwrap();

        // When
        let result = PermanentKeyStorage::new(Box::new(backend)).await;

        // Then
        assert!(result.is_err());
    }

    #[rstest]
    #[case::next_epoch(
        &[(0, 1), (1, 1)],
        &["epoch_0_with_1_domains", "epoch_1_with_1_domains"],
    )]
    #[case::two_epochs_later(
        &[(0, 1), (1, 1), (2, 1)],
        &["epoch_1_with_1_domains", "epoch_2_with_1_domains"],
    )]
    #[case::added_domain(&[(0, 1), (0, 2)], &["epoch_0_with_2_domains"])]
    #[case::added_domain_after_an_epoch_change(
        &[(0, 1), (1, 1), (1, 2)],
        &["epoch_0_with_1_domains", "epoch_1_with_2_domains"],
    )]
    #[tokio::test]
    async fn store__should_keep_only_the_latest_keyset_and_the_newest_of_an_earlier_epoch(
        #[case] epochs_and_domains: &[(u64, u64)],
        #[case] expected_files: &[&str],
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let keysets = keysets_of_one_key_per_domain(epochs_and_domains, &mut rng);
        let (latest, earlier) = keysets.split_last().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let storage = PermanentKeyStorage::new(Box::new(backend)).await.unwrap();
        for keyset in earlier {
            storage.store(keyset).await.unwrap();
        }

        // When
        storage.store(latest).await.unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_key_files(temp.path()),
            expected_files
        );
        assert_eq!(&storage.load().await.unwrap().unwrap(), latest);
    }

    /// Keysets of the given epochs and domain counts, all holding shares of the same keys.
    fn keysets_of_one_key_per_domain(
        epochs_and_domains: &[(u64, u64)],
        rng: &mut StdRng,
    ) -> Vec<PermanentKeyshareData> {
        let max_domains = epochs_and_domains
            .iter()
            .map(|&(_, num_domains)| num_domains)
            .max()
            .unwrap();
        let keys: Vec<Keyshare> = (0..max_domains)
            .map(|domain_id| test_utils::generate_dummy_keyshare(0, domain_id, 1, rng))
            .collect();
        epochs_and_domains
            .iter()
            .map(|&(epoch_id, num_domains)| {
                let keyshares: Vec<Keyshare> = (0..num_domains)
                    .zip(&keys)
                    .map(|(domain_id, key)| Keyshare {
                        key_id: test_utils::make_key_id(epoch_id, domain_id, 1),
                        data: key.data.clone(),
                    })
                    .collect();
                KeysetBuilder::from_keyshares(epoch_id, &keyshares).permanent_key_data()
            })
            .collect()
    }

    /// The backend makes the last keyset it stores the stored one, whatever its epoch.
    #[rstest]
    #[case::older_than_the_previous_epoch(
        &[0, 1, 2],
        &["epoch_1_with_1_domains", "epoch_2_with_1_domains"],
    )]
    #[case::not_newer_than_the_stored_one(
        &[0, 1, 3, 2],
        &["epoch_1_with_1_domains", "epoch_2_with_1_domains", "epoch_3_with_1_domains"],
    )]
    #[tokio::test]
    async fn prune__should_delete_only_the_keysets_older_than_the_stored_one_and_its_predecessor(
        #[case] epochs_in_storing_order: &[u64],
        #[case] expected_files: &[&str],
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let keysets: Vec<PermanentKeyshareData> = epochs_in_storing_order
            .iter()
            .map(|&epoch_id| {
                KeysetBuilder::new_populated(epoch_id, 1, &mut rng).permanent_key_data()
            })
            .collect();
        for keyset in &keysets {
            backend
                .store(
                    &serde_json::to_vec(keyset).unwrap(),
                    &keyset.storage_identifier().to_string(),
                )
                .await
                .unwrap();
        }
        let storage = PermanentKeyStorage::new(Box::new(backend)).await.unwrap();

        // When
        storage.prune().await.unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_key_files(temp.path()),
            expected_files
        );
        assert_eq!(storage.load().await.unwrap().as_ref(), keysets.last());
    }

    #[tokio::test]
    async fn prune__should_delete_nothing_without_a_stored_keyset() {
        // Given
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let keyset = KeysetBuilder::new_populated(0, 1, &mut rng).permanent_key_data();
        backend
            .store(
                &serde_json::to_vec(&keyset).unwrap(),
                &keyset.storage_identifier().to_string(),
            )
            .await
            .unwrap();
        std::fs::remove_file(home_paths::permanent_key_link(temp.path())).unwrap();
        let storage = PermanentKeyStorage::new(Box::new(backend)).await.unwrap();

        // When
        storage.prune().await.unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_key_files(temp.path()),
            vec![keyset.storage_identifier().to_string()]
        );
    }

    #[rstest]
    #[case::nothing_next_to_only_the_previous_epoch(
        (1, 1),
        &["epoch_0_with_1_domains", "epoch_1_with_1_domains"],
        &[],
    )]
    #[case::the_epochs_before_the_previous_one(
        (3, 1),
        &[
            "epoch_0_with_1_domains",
            "epoch_1_with_1_domains",
            "epoch_2_with_1_domains",
            "epoch_3_with_1_domains",
        ],
        &["epoch_0_with_1_domains", "epoch_1_with_1_domains"],
    )]
    #[case::the_epochs_before_the_previous_one_across_a_skipped_epoch(
        (3, 1),
        &["epoch_0_with_1_domains", "epoch_1_with_1_domains", "epoch_3_with_1_domains"],
        &["epoch_0_with_1_domains"],
    )]
    #[case::the_older_keysets_of_the_previous_epoch(
        (2, 1),
        &["epoch_1_with_1_domains", "epoch_1_with_2_domains", "epoch_2_with_1_domains"],
        &["epoch_1_with_1_domains"],
    )]
    #[case::the_older_keysets_of_the_current_epoch(
        (1, 2),
        &["epoch_0_with_1_domains", "epoch_1_with_1_domains", "epoch_1_with_2_domains"],
        &["epoch_1_with_1_domains"],
    )]
    #[case::not_newer_keysets(
        (2, 1),
        &[
            "epoch_0_with_1_domains",
            "epoch_1_with_1_domains",
            "epoch_2_with_1_domains",
            "epoch_2_with_2_domains",
            "epoch_3_with_1_domains",
        ],
        &["epoch_0_with_1_domains"],
    )]
    #[case::not_other_names(
        (2, 1),
        &[
            "epoch_0_with_1_domains",
            "epoch_00_with_1_domains",
            "epoch_+0_with_1_domains",
            "epoch_0_with_1_domains.bak",
            "epoch_1_with_1_domains",
            "epoch_2_with_1_domains",
            "key",
        ],
        &["epoch_0_with_1_domains"],
    )]
    fn identifiers_to_delete__should_return_only_older_keysets_except_the_newest_of_an_earlier_epoch(
        #[case] current: (u64, usize),
        #[case] stored: &[&str],
        #[case] expected: &[&str],
    ) {
        // Given
        let current = StorageIdentifier::new(EpochId::new(current.0), current.1);
        let stored: Vec<String> = stored.iter().map(ToString::to_string).collect();

        // When
        let to_delete = super::identifiers_to_delete(current, &stored);

        // Then
        assert_eq!(to_delete, expected);
    }
}
