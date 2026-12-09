use super::Keyshare;
use anyhow::Context;
use derive_more::{Constructor, Display};
use mpc_primitives::{EpochId, domain::DomainId};
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
pub trait PermanentKeyStorageBackend: Send + Sync {
    /// Loads the latest stored data; or None if no data was ever stored.
    fn load(&self) -> impl Future<Output = anyhow::Result<Option<Vec<u8>>>> + Send;
    /// Stores the data, making it the latest. The local backend writes the data to a file named
    /// after `identifier` and then points the main file at it.
    fn store(
        &self,
        data: &[u8],
        identifier: StorageIdentifier,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Lists the identifiers that data is stored under.
    fn list(&self) -> impl Future<Output = anyhow::Result<BTreeSet<StorageIdentifier>>> + Send;
    /// Deletes the data stored under `identifiers`. Never changes what [`Self::load`] returns.
    fn delete(
        &self,
        identifiers: BTreeSet<StorageIdentifier>,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Manages permanent keyshares. These are the keyshares we see from the Running state.
/// When we generate or reshare a key, that key goes into temporary key storage first,
/// and only when we transition to Running do we move it to permanent key storage.
///
/// Keysets older than the latest one are deleted, since a share of an earlier epoch still counts
/// towards reconstructing the key. The exception is the newest keyset of an earlier epoch, kept
/// as a fallback should the keys of the latest epoch prove unusable.
pub struct PermanentKeyStorage<B> {
    backend: B,
}

impl<B: PermanentKeyStorageBackend> PermanentKeyStorage<B> {
    pub async fn new(backend: B) -> anyhow::Result<Self> {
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
            .delete(identifiers_to_delete(current, &stored))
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
        let identifier = keyshare_data.storage_identifier();
        let existing = self.load().await.context("Checking existing keyshare")?;
        if let Some(existing) = existing {
            let existing_identifier = existing.storage_identifier();
            anyhow::ensure!(
                identifier.replaces(existing_identifier) == Replacement::Replaces,
                "{existing_identifier} must not be replaced by {identifier}"
            );
            let is_same_epoch_id = existing.epoch_id().get() == keyshare_data.epoch_id().get();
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
        self.backend
            .store(&super::to_json_zeroizing(keyshare_data)?, identifier)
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
/// Never returns a newer keyset, so that no keyset is lost when `current` is not the latest one.
fn identifiers_to_delete(
    current: StorageIdentifier,
    stored: &BTreeSet<StorageIdentifier>,
) -> BTreeSet<StorageIdentifier> {
    let older = stored.range(..current);
    let previous = older.clone().rfind(|id| id.epoch_id < current.epoch_id);
    older.filter(|id| Some(*id) != previous).copied().collect()
}

/// Identifier under which [`PermanentKeyStorage`] stores a keyset. Orders keysets by age, since
/// a keyset only ever gains domains within an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Constructor, Display)]
#[display("epoch_{epoch_id}_with_{num_domains}_domains")]
pub struct StorageIdentifier {
    epoch_id: EpochId,
    num_domains: usize,
}

impl StorageIdentifier {
    /// Parses exactly the identifiers that [`std::fmt::Display`] writes.
    pub(crate) fn parse(identifier: &str) -> Option<Self> {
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

    fn replaces(self, existing: Self) -> Replacement {
        let is_older_epoch = self.epoch_id < existing.epoch_id;
        let has_fewer_domains = self.num_domains < existing.num_domains;
        let is_same_epoch_without_new_domains =
            self.epoch_id == existing.epoch_id && self.num_domains <= existing.num_domains;
        if is_older_epoch || has_fewer_domains || is_same_epoch_without_new_domains {
            Replacement::MustNotReplace
        } else {
            Replacement::Replaces
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Replacement {
    Replaces,
    MustNotReplace,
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
    use std::collections::BTreeSet;

    fn id(name: &str) -> StorageIdentifier {
        StorageIdentifier::parse(name).unwrap()
    }

    #[tokio::test]
    async fn test_load_store() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let storage = PermanentKeyStorage::new(backend).await.unwrap();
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
        // Cannot store newer epoch with fewer domains
        let keys = vec![Keyshare {
            key_id: test_utils::make_key_id(2, 0, 8),
            data: key_1_alternate.data.clone(),
        }];
        let permanent_keyshare = KeysetBuilder::from_keyshares(2, &keys).permanent_key_data();
        let _ = storage
            .store(&permanent_keyshare)
            .await
            .expect_err("Storing fewer domains for a newer epoch should fail");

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
            .store(
                &serde_json::to_vec(&legacy_keyshare).unwrap(),
                id("epoch_1_with_1_domains"),
            )
            .await
            .unwrap();

        // When
        let result = PermanentKeyStorage::new(backend).await;

        // Then
        assert!(result.is_err());
    }

    #[rstest]
    #[case::next_epoch(
        &[(0, 1), (1, 1)],
        &[id("epoch_0_with_1_domains"), id("epoch_1_with_1_domains")],
    )]
    #[case::two_epochs_later(
        &[(0, 1), (1, 1), (2, 1)],
        &[id("epoch_1_with_1_domains"), id("epoch_2_with_1_domains")],
    )]
    #[case::added_domain(&[(0, 1), (0, 2)], &[id("epoch_0_with_2_domains")])]
    #[case::added_domain_after_an_epoch_change(
        &[(0, 1), (1, 1), (1, 2)],
        &[id("epoch_0_with_1_domains"), id("epoch_1_with_2_domains")],
    )]
    #[tokio::test]
    async fn store__should_keep_only_the_latest_keyset_and_the_newest_of_an_earlier_epoch(
        #[case] epochs_and_domains: &[(u64, u64)],
        #[case] expected: &[StorageIdentifier],
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let keysets = keysets_of_one_key_per_domain(epochs_and_domains, &mut rng);
        let (latest, earlier) = keysets.split_last().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let storage = PermanentKeyStorage::new(backend).await.unwrap();
        for keyset in earlier {
            storage.store(keyset).await.unwrap();
        }

        // When
        storage.store(latest).await.unwrap();

        // Then
        assert_eq!(test_utils::list_permanent_keysets(temp.path()), expected);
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
        &[id("epoch_1_with_1_domains"), id("epoch_2_with_1_domains")],
    )]
    #[case::not_newer_than_the_stored_one(
        &[0, 1, 3, 2],
        &[
            id("epoch_1_with_1_domains"),
            id("epoch_2_with_1_domains"),
            id("epoch_3_with_1_domains"),
        ],
    )]
    #[tokio::test]
    async fn prune__should_delete_only_older_keysets_except_the_newest_of_an_earlier_epoch(
        #[case] epochs_in_storing_order: &[u64],
        #[case] expected: &[StorageIdentifier],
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
        test_utils::store_without_pruning(&backend, &keysets).await;
        let storage = PermanentKeyStorage::new(backend).await.unwrap();

        // When
        storage.prune().await.unwrap();

        // Then
        assert_eq!(test_utils::list_permanent_keysets(temp.path()), expected);
        assert_eq!(storage.load().await.unwrap().as_ref(), keysets.last());
    }

    #[tokio::test]
    async fn prune__should_delete_nothing_without_a_stored_keyset() {
        // Given
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let temp = tempfile::tempdir().unwrap();
        let backend = test_utils::open_test_permanent_backend(temp.path()).await;
        let keysets = keysets_of_one_key_per_domain(&[(0, 1), (1, 1), (2, 1)], &mut rng);
        test_utils::store_without_pruning(&backend, &keysets).await;
        std::fs::remove_file(home_paths::permanent_key_link(temp.path())).unwrap();
        let storage = PermanentKeyStorage::new(backend).await.unwrap();

        // When
        storage.prune().await.unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_keysets(temp.path()),
            [
                id("epoch_0_with_1_domains"),
                id("epoch_1_with_1_domains"),
                id("epoch_2_with_1_domains"),
            ]
        );
    }

    #[rstest]
    #[case::nothing_next_to_only_the_previous_epoch(
        id("epoch_1_with_1_domains"),
        &[id("epoch_0_with_1_domains"), id("epoch_1_with_1_domains")],
        &[],
    )]
    #[case::the_epochs_before_the_previous_one(
        id("epoch_3_with_1_domains"),
        &[
            id("epoch_0_with_1_domains"),
            id("epoch_1_with_1_domains"),
            id("epoch_2_with_1_domains"),
            id("epoch_3_with_1_domains"),
        ],
        &[id("epoch_0_with_1_domains"), id("epoch_1_with_1_domains")],
    )]
    #[case::the_epochs_before_the_previous_one_across_a_skipped_epoch(
        id("epoch_3_with_1_domains"),
        &[
            id("epoch_0_with_1_domains"),
            id("epoch_1_with_1_domains"),
            id("epoch_3_with_1_domains"),
        ],
        &[id("epoch_0_with_1_domains")],
    )]
    #[case::the_older_keysets_of_the_previous_epoch(
        id("epoch_2_with_1_domains"),
        &[
            id("epoch_1_with_1_domains"),
            id("epoch_1_with_2_domains"),
            id("epoch_2_with_1_domains"),
        ],
        &[id("epoch_1_with_1_domains")],
    )]
    #[case::the_older_keysets_of_the_current_epoch(
        id("epoch_1_with_2_domains"),
        &[
            id("epoch_0_with_1_domains"),
            id("epoch_1_with_1_domains"),
            id("epoch_1_with_2_domains"),
        ],
        &[id("epoch_1_with_1_domains")],
    )]
    #[case::not_newer_keysets(
        id("epoch_2_with_1_domains"),
        &[
            id("epoch_0_with_1_domains"),
            id("epoch_1_with_1_domains"),
            id("epoch_2_with_1_domains"),
            id("epoch_2_with_2_domains"),
            id("epoch_3_with_1_domains"),
        ],
        &[id("epoch_0_with_1_domains")],
    )]
    fn identifiers_to_delete__should_return_only_older_keysets_except_the_newest_of_an_earlier_epoch(
        #[case] current: StorageIdentifier,
        #[case] stored: &[StorageIdentifier],
        #[case] expected: &[StorageIdentifier],
    ) {
        // Given
        let stored: BTreeSet<_> = stored.iter().copied().collect();
        let expected: BTreeSet<_> = expected.iter().copied().collect();

        // When
        let to_delete = super::identifiers_to_delete(current, &stored);

        // Then
        assert_eq!(to_delete, expected);
    }

    #[rstest]
    #[case::the_written_form(
        "epoch_2_with_3_domains",
        Some(StorageIdentifier::new(EpochId::new(2), 3))
    )]
    #[case::a_leading_zero("epoch_02_with_3_domains", None)]
    #[case::a_plus_sign("epoch_+2_with_3_domains", None)]
    #[case::an_extension("epoch_2_with_3_domains.bak", None)]
    #[case::another_name("key", None)]
    fn parse__should_accept_only_what_display_writes(
        #[case] name: &str,
        #[case] expected: Option<StorageIdentifier>,
    ) {
        // When
        let parsed = StorageIdentifier::parse(name);

        // Then
        assert_eq!(parsed, expected);
    }

    #[test]
    fn storage_identifier__should_not_change() {
        // Given
        // 2 and 10 in both fields: every combination of an older, equal or later epoch with fewer,
        // as many or more domains occurs, and comparing the names as strings would put 10 before 2.
        let identifiers = [
            StorageIdentifier::new(EpochId::new(2), 2),
            StorageIdentifier::new(EpochId::new(2), 10),
            StorageIdentifier::new(EpochId::new(10), 2),
            StorageIdentifier::new(EpochId::new(10), 10),
        ];

        // When
        let replacements = identifiers
            .iter()
            .flat_map(|new| {
                identifiers
                    .iter()
                    .map(move |existing| format!("{new} {:?} {existing}", new.replaces(*existing)))
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Then
        insta::assert_snapshot!(replacements);
    }
}
