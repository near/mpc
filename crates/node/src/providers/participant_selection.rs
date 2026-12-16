use crate::network::liveness::ReadAllAliveParticipants;
use crate::primitives::ParticipantId;
use rand::prelude::IteratorRandom;

pub trait SelectParticipants {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Selects `participant_count` participants: the `leader` plus others from the
    /// `eligible_participants` set.
    fn select_participants(
        &self,
        leader: ParticipantId,
        eligible_participants: &[ParticipantId],
        participant_count: usize,
    ) -> Result<Vec<ParticipantId>, Self::Error>;
}

#[derive(Clone)]
pub struct AliveParticipantSelector<T> {
    network_connectivity: T,
}

impl<T> AliveParticipantSelector<T> {
    pub fn new(network_connectivity: T) -> Self {
        Self {
            network_connectivity,
        }
    }
}

impl<T> SelectParticipants for AliveParticipantSelector<T>
where
    T: ReadAllAliveParticipants,
{
    type Error = SelectParticipantsError;

    /// Selects the participants other than the `leader` uniformly at random among the alive
    /// `eligible_participants`.
    fn select_participants(
        &self,
        leader: ParticipantId,
        eligible_participants: &[ParticipantId],
        participant_count: usize,
    ) -> Result<Vec<ParticipantId>, SelectParticipantsError> {
        let alive_participants = self.network_connectivity.read_alive_participants();
        if !alive_participants.contains(&leader) {
            return Err(SelectParticipantsError::DeadLeader { leader });
        }
        let mut participants = alive_participants
            .into_iter()
            .filter(|participant| {
                let participant_is_not_leader = *participant != leader;
                let participant_is_eligible = eligible_participants.contains(participant);
                participant_is_not_leader && participant_is_eligible
            })
            .sample(&mut rand::rng(), participant_count.saturating_sub(1));
        participants.push(leader);
        if participants.len() != participant_count {
            return Err(SelectParticipantsError::NotEnoughAliveParticipants {
                needed: participant_count,
                available: participants.len(),
            });
        }
        Ok(participants)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SelectParticipantsError {
    #[error("the leader {leader} is not alive")]
    DeadLeader { leader: ParticipantId },
    #[error("not enough alive participants: need {needed}, got {available}")]
    NotEnoughAliveParticipants { needed: usize, available: usize },
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{AliveParticipantSelector, SelectParticipants, SelectParticipantsError};
    use crate::network::liveness::testing::MockLivenessReader;
    use crate::primitives::ParticipantId;
    use rstest::rstest;

    const ME: ParticipantId = ParticipantId::from_raw(0);
    const PEER: ParticipantId = ParticipantId::from_raw(1);
    const OTHER_PEER: ParticipantId = ParticipantId::from_raw(2);

    #[rstest]
    #[case::all_peers_alive_and_eligible(
        Inputs {
            connected_participants: &[PEER, OTHER_PEER],
            leader: ME,
            eligible_participants: &[ME, PEER, OTHER_PEER],
            participant_count: 3,
        },
        Ok(vec![ME, PEER, OTHER_PEER])
    )]
    #[case::peer_not_alive(
        Inputs {
            connected_participants: &[PEER],
            leader: ME,
            eligible_participants: &[ME, PEER, OTHER_PEER],
            participant_count: 3,
        },
        Err(SelectParticipantsError::NotEnoughAliveParticipants { needed: 3, available: 2 })
    )]
    #[case::peer_not_eligible(
        Inputs {
            connected_participants: &[PEER, OTHER_PEER],
            leader: ME,
            eligible_participants: &[ME, PEER],
            participant_count: 3,
        },
        Err(SelectParticipantsError::NotEnoughAliveParticipants { needed: 3, available: 2 })
    )]
    #[case::no_participant_eligible(
        Inputs {
            connected_participants: &[PEER, OTHER_PEER],
            leader: ME,
            eligible_participants: &[],
            participant_count: 3,
        },
        Err(SelectParticipantsError::NotEnoughAliveParticipants { needed: 3, available: 1 })
    )]
    #[case::leader_not_alive(
        Inputs {
            connected_participants: &[PEER],
            leader: OTHER_PEER,
            eligible_participants: &[ME, PEER, OTHER_PEER],
            participant_count: 3,
        },
        Err(SelectParticipantsError::DeadLeader { leader: OTHER_PEER })
    )]
    #[case::fewer_requested_than_alive_and_eligible(
        Inputs {
            connected_participants: &[PEER, OTHER_PEER],
            leader: ME,
            eligible_participants: &[ME, PEER, OTHER_PEER],
            participant_count: 1,
        },
        Ok(vec![ME])
    )]
    fn select_participants__should_only_select_the_leader_and_alive_eligible_participants(
        #[case] inputs: Inputs,
        #[case] expected: Result<Vec<ParticipantId>, SelectParticipantsError>,
    ) {
        // Given
        let selector = AliveParticipantSelector::new(MockLivenessReader::new(
            ME,
            inputs.connected_participants,
        ));

        // When
        let selected = selector.select_participants(
            inputs.leader,
            inputs.eligible_participants,
            inputs.participant_count,
        );

        // Then
        let selected = selected.map(|mut participants| {
            participants.sort();
            participants
        });
        assert_eq!(selected, expected);
    }

    struct Inputs {
        connected_participants: &'static [ParticipantId],
        leader: ParticipantId,
        eligible_participants: &'static [ParticipantId],
        participant_count: usize,
    }
}
