use derive_more::{Constructor, Display};
use mpc_primitives::EpochId;

/// Identifier under which [`PermanentKeyStorage`](super::PermanentKeyStorage) stores a keyset.
/// Orders keysets by age, since a keyset only ever gains domains within an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Constructor, Display)]
#[display("epoch_{epoch_id}_with_{num_domains}_domains")]
pub struct StorageIdentifier {
    pub(super) epoch_id: EpochId,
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

    pub(super) fn replaces(self, existing: Self) -> Replacement {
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
pub(super) enum Replacement {
    Replaces,
    MustNotReplace,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::StorageIdentifier;
    use mpc_primitives::EpochId;
    use rstest::rstest;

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
