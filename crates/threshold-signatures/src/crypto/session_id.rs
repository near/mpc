use frost_core::VerifyingKey;
use serde::{Deserialize, Serialize};

use super::{
    ciphersuite::Ciphersuite,
    hash::{self, HashOutput},
};
use crate::{ReconstructionThreshold, errors::ProtocolError, participants::ParticipantList};

/// Identifier that binds the hashes of a protocol to its session.
/// TODO(#5547): unify with the session ids of triple generation and KOS15.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionId(HashOutput);

impl SessionId {
    /// Derives the identifier of a domain under the `prefix` of a protocol.
    /// All participants of the domain derive the same value in every run.
    /// It must not be used where a protocol needs a run-unique identifier.
    pub fn derive<C: Ciphersuite>(
        prefix: &[u8],
        master_public_key: &VerifyingKey<C>,
        domain_id: u64,
        participants: &ParticipantList,
        threshold: ReconstructionThreshold,
    ) -> Result<Self, ProtocolError> {
        let key = master_public_key
            .serialize()
            .map_err(|_| ProtocolError::PointSerialization)?;
        hash::hash(&(prefix, key, domain_id, participants, threshold)).map(Self)
    }
}

impl From<HashOutput> for SessionId {
    fn from(hash: HashOutput) -> Self {
        Self(hash)
    }
}

impl AsRef<[u8]> for SessionId {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use frost_core::Group;
    use k256::Scalar;
    use rstest::rstest;

    use super::*;
    use crate::{
        ecdsa::{Secp256K1Group, Secp256K1Sha256},
        participants::Participant,
    };

    struct Inputs {
        prefix: &'static [u8],
        master_secret: u64,
        domain_id: u64,
        participants: Vec<u32>,
        threshold: usize,
    }

    impl Default for Inputs {
        fn default() -> Self {
            Self {
                prefix: b"prefix",
                master_secret: 1,
                domain_id: 0,
                participants: vec![0, 1, 2],
                threshold: 2,
            }
        }
    }

    fn derive(inputs: &Inputs) -> SessionId {
        let point = Secp256K1Group::generator() * Scalar::from(inputs.master_secret);
        let key = VerifyingKey::<Secp256K1Sha256>::new(point);
        let participants: Vec<_> = inputs
            .participants
            .iter()
            .copied()
            .map(Participant::from)
            .collect();
        SessionId::derive(
            inputs.prefix,
            &key,
            inputs.domain_id,
            &ParticipantList::new(&participants).unwrap(),
            inputs.threshold.into(),
        )
        .unwrap()
    }

    #[test]
    fn derive__should_not_depend_on_the_order_of_the_participants() {
        // Given
        let shuffled = Inputs {
            participants: vec![2, 0, 1],
            ..Inputs::default()
        };

        // When
        let sid = derive(&shuffled);

        // Then
        assert_eq!(sid, derive(&Inputs::default()));
    }

    #[rstest]
    #[case::other_prefix(Inputs { prefix: b"other", ..Inputs::default() })]
    #[case::other_key(Inputs { master_secret: 2, ..Inputs::default() })]
    #[case::other_domain(Inputs { domain_id: 1, ..Inputs::default() })]
    #[case::other_participants(Inputs { participants: vec![0, 1, 3], ..Inputs::default() })]
    #[case::other_threshold(Inputs { threshold: 3, ..Inputs::default() })]
    fn derive__should_differ_when_an_input_differs(#[case] inputs: Inputs) {
        // Given
        let sid = derive(&Inputs::default());

        // When
        let other_sid = derive(&inputs);

        // Then
        assert_ne!(sid, other_sid);
    }

    #[test]
    fn derive__should_match_snapshot() {
        // Given
        let inputs = Inputs::default();

        // When
        let sid = derive(&inputs);

        // Then
        insta::assert_snapshot!(hex::encode(sid.as_ref()));
    }

    #[test]
    fn serialize__should_match_snapshot() {
        // Given
        let sid = derive(&Inputs::default());

        // When
        let serialized = rmp_serde::to_vec(&sid).unwrap();

        // Then
        insta::assert_snapshot!(hex::encode(serialized));
    }
}
