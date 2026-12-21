use crate::config::{ParticipantInfo, ParticipantStatus, ParticipantsConfig};
use crate::indexer;
use crate::primitives::ParticipantId;
use anyhow::Context;
use ed25519_dalek::VerifyingKey;
use mpc_primitives::EpochId;
use mpc_primitives::KeyEventId as ContractKeyEventId;
use near_account_id::AccountId;
use near_contract_transport::{BlockHeight, ViewContract};
use near_mpc_contract_interface::client::MpcContractHandle;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::{
    GovernanceThresholdParameters, KeyEvent, ProtocolContractState,
};
use near_mpc_crypto_types::{KeyForDomain as ContractKeyForDomain, Keyset as ContractKeyset};
use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::watch;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractKeyEventInstance {
    pub id: ContractKeyEventId,
    pub domain: dtos::DomainConfig,
    pub started: bool,
    pub completed: BTreeSet<ParticipantId>,
    pub completed_domains: Vec<ContractKeyForDomain>,
}

pub fn convert_key_event_to_instance(
    key_event: &KeyEvent,
    current_height: BlockHeight,
    completed_domains: Vec<dtos::KeyForDomain>,
    per_domain_thresholds: &BTreeMap<dtos::DomainId, dtos::ReconstructionThreshold>,
) -> anyhow::Result<ContractKeyEventInstance> {
    let completed_domains: Vec<ContractKeyForDomain> = completed_domains
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<_, _>>()?;

    // `per_domain_thresholds` holds only *changed* thresholds; a domain with no
    // entry (and the initializing path's empty map) keeps its key event's own.
    let mut domain = key_event.domain.clone();
    domain.reconstruction_threshold = per_domain_thresholds
        .get(&domain.id)
        .copied()
        .unwrap_or(domain.reconstruction_threshold);

    Ok(match &key_event.instance {
        Some(current_instance) if current_height < current_instance.expires_on => {
            ContractKeyEventInstance {
                id: dtos::KeyEventId {
                    epoch_id: key_event.epoch_id,
                    domain_id: key_event.domain.id,
                    attempt_id: current_instance.attempt_id,
                },
                domain,
                started: true,
                completed: current_instance
                    .completed
                    .iter()
                    .map(|p| (*p).into())
                    .collect(),
                completed_domains,
            }
        }
        _ => ContractKeyEventInstance {
            id: dtos::KeyEventId {
                epoch_id: key_event.epoch_id,
                domain_id: key_event.domain.id,
                attempt_id: key_event.next_attempt_id,
            },
            domain,
            started: false,
            completed: BTreeSet::new(),
            completed_domains,
        },
    })
}

impl ContractKeyEventInstance {
    pub fn compare_to_expected_key_event_id(
        &self,
        expected: &ContractKeyEventId,
    ) -> KeyEventIdComparisonResult {
        let contract_state = (
            self.id.epoch_id.get(),
            *self.id.domain_id,
            self.id.attempt_id.get(),
        );
        let expected_state = (
            expected.epoch_id.get(),
            *expected.domain_id,
            expected.attempt_id.get(),
        );
        if contract_state < expected_state {
            KeyEventIdComparisonResult::RemoteBehind
        } else if contract_state > expected_state {
            KeyEventIdComparisonResult::RemoteAhead
        } else if self.started {
            KeyEventIdComparisonResult::RemoteMatches
        } else {
            KeyEventIdComparisonResult::RemoteBehind
        }
    }
}

#[derive(Debug)]
#[expect(clippy::enum_variant_names)]
pub enum KeyEventIdComparisonResult {
    /// Contract has already moved past the expected key event ID, meaning that the computation
    /// corresponding to the expected key event ID should be aborted.
    RemoteAhead,
    /// The active key event ID in the contract matches the expected. The computation should be
    /// carried out.
    RemoteMatches,
    /// The active key event ID in the contract has not yet progressed to the expected. The
    /// computation should wait.
    RemoteBehind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRunningState {
    pub keyset: ContractKeyset,
    pub domains: Vec<dtos::DomainConfig>,
    pub participants: ParticipantsConfig,
    pub resharing_state: Option<ContractResharingState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractInitializingState {
    pub participants: ParticipantsConfig,
    pub key_event: ContractKeyEventInstance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractResharingState {
    pub new_participants: ParticipantsConfig,
    pub reshared_keys: ContractKeyset,
    pub key_event: ContractKeyEventInstance,
}

/// A stripped-down version of the contract state, containing only the state
/// that the MPC node cares about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractState {
    Invalid,
    Initializing(ContractInitializingState),
    Running(ContractRunningState),
}

#[cfg(test)]
impl ContractState {
    pub fn change_participant_pk(
        &mut self,
        account_id: &AccountId,
        new_p2p_public_key: VerifyingKey,
    ) {
        match self {
            ContractState::Invalid => panic!("invalid contract state"),
            ContractState::Initializing(init) => {
                init.participants
                    .change_participant_pk(account_id, new_p2p_public_key)
                    .expect("require participant");
            }
            ContractState::Running(running) => {
                if let Some(resharing) = running.resharing_state.as_mut() {
                    resharing
                        .new_participants
                        .change_participant_pk(account_id, new_p2p_public_key)
                        .expect("require participant");
                    let _ = running
                        .participants
                        .change_participant_pk(account_id, new_p2p_public_key);
                } else {
                    running
                        .participants
                        .change_participant_pk(account_id, new_p2p_public_key)
                        .expect("require participant");
                }
            }
        }
    }
}

impl ContractState {
    pub fn from_contract_state(
        state: &ProtocolContractState,
        height: BlockHeight,
        port_override: Option<u16>,
    ) -> anyhow::Result<Self> {
        Ok(match state {
            ProtocolContractState::NotInitialized => ContractState::Invalid,
            ProtocolContractState::Initializing(state) => {
                ContractState::Initializing(ContractInitializingState {
                    participants: convert_participant_infos(
                        state.generating_key.parameters.clone(),
                        port_override,
                    )?,
                    key_event: convert_key_event_to_instance(
                        &state.generating_key,
                        height,
                        state.generated_keys.clone(),
                        &BTreeMap::new(),
                    )
                    .context("failed to convert initializing key event")?,
                })
            }
            ProtocolContractState::Running(running_state) => {
                ContractState::Running(ContractRunningState {
                    keyset: running_state.keyset.clone(),
                    domains: running_state.domains.domains.clone(),
                    participants: convert_participant_infos(
                        running_state.parameters.clone(),
                        port_override,
                    )?,
                    resharing_state: None,
                })
            }
            ProtocolContractState::Resharing(state) => {
                let key_event = convert_key_event_to_instance(
                    &state.resharing_key,
                    height,
                    state.reshared_keys.clone(),
                    &state.per_domain_thresholds,
                )
                .context("failed to convert resharing key event")?;

                let resharing_state = Some(ContractResharingState {
                    new_participants: convert_participant_infos(
                        state.resharing_key.parameters.clone(),
                        port_override,
                    )?,
                    reshared_keys: dtos::Keyset {
                        epoch_id: state.resharing_key.epoch_id,
                        domains: state.reshared_keys.clone(),
                    },
                    key_event,
                });

                let running_state = state.previous_running_state.clone();

                ContractState::Running(ContractRunningState {
                    keyset: running_state.keyset.clone(),
                    domains: running_state.domains.domains.clone(),
                    participants: convert_participant_infos(
                        running_state.parameters.clone(),
                        port_override,
                    )?,
                    resharing_state,
                })
            }
        })
    }

    /// The participant set the P2P mesh connects to for the running job: prospective participants
    /// during resharing, otherwise the running participants; `None` when no mesh is established.
    ///
    /// During resharing the single mesh is built from `new_participants` and shared by both the
    /// signing and resharing protocols (signing routes its `old ∩ new` subset over it), so peer
    /// addresses must be resolved against that set — using the old set would leave joining nodes
    /// unresolved.
    pub fn mesh_participants(&self) -> Option<&ParticipantsConfig> {
        match self {
            ContractState::Running(running) => Some(match &running.resharing_state {
                Some(resharing) => &resharing.new_participants,
                None => &running.participants,
            }),
            ContractState::Invalid | ContractState::Initializing(_) => None,
        }
    }

    /// Epoch id of the keyset the contract currently holds; `None` before the first keyset exists.
    /// Stays at the old epoch during a resharing, until the new keyset is stored.
    pub fn epoch_id(&self) -> Option<EpochId> {
        match self {
            ContractState::Running(running) => Some(running.keyset.epoch_id),
            ContractState::Invalid | ContractState::Initializing(_) => None,
        }
    }

    /// Returns the participation status of the given node in the current contract state.
    ///
    /// Determines whether the node is active or inactive based on its account ID and P2P public key
    /// During a resharing, any participants that are not part of the prospective epochs will be
    /// considered inactive.
    pub fn node_status(
        &self,
        account_id: &AccountId,
        p2p_public_key: &VerifyingKey,
    ) -> ParticipantStatus {
        let participant_set = match self {
            ContractState::Invalid => {
                return ParticipantStatus::Inactive;
            }
            ContractState::Initializing(initializing) => &initializing.participants,
            ContractState::Running(running) => {
                if let Some(resharing) = &running.resharing_state {
                    &resharing.new_participants
                } else {
                    &running.participants
                }
            }
        };
        participant_set.participant_status(account_id, p2p_public_key)
    }
}

/// Continuously monitors the contract state. Every time the state changes,
/// sends the new state via the provided sender. This is a long-running task.
pub async fn monitor_contract_state<V: ViewContract + Clone + Send + Sync + 'static>(
    contract: MpcContractHandle<V>,
    port_override: Option<u16>,
    protocol_state_sender: watch::Sender<dtos::ProtocolContractState>,
) -> watch::Receiver<ContractState> {
    const CONTRACT_STATE_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
    let mut refresh_interval_tick = tokio::time::interval(CONTRACT_STATE_REFRESH_INTERVAL);

    let mut fetch_contract_state = async move || {
        loop {
            // first tick returns immediately
            refresh_interval_tick.tick().await;

            tracing::debug!(target: "indexer", "querying contract state");

            let (height, protocol_state) = match contract.state().await {
                Ok(observed) => (observed.observed_at, observed.value),
                Err(e) => {
                    indexer::log_contract_read_error(
                        "error reading config from chain during state",
                        &e,
                    );
                    tokio::time::sleep(CONTRACT_STATE_REFRESH_INTERVAL).await;
                    continue;
                }
            };

            let result = ContractState::from_contract_state(&protocol_state, height, port_override);

            protocol_state_sender.send(protocol_state).unwrap();

            let state = match result {
                Ok(state) => state,
                Err(e) => {
                    tracing::error!(target: "mpc", "error converting contract state obtained from chain: {:?}", e);
                    continue;
                }
            };

            break state;
        }
    };

    let initial_contract_state = fetch_contract_state().await;
    let (contract_state_sender, contract_state_receiver) = watch::channel(initial_contract_state);

    tokio::spawn(async move {
        loop {
            let contract_state = fetch_contract_state().await;
            tracing::debug!(target: "indexer", "got mpc contract state {:?}", contract_state);

            contract_state_sender.send_if_modified(|watched_state| {
                if *watched_state != contract_state {
                    tracing::info!("Contract state changed: {:?}", contract_state);
                    *watched_state = contract_state;
                    true
                } else {
                    false
                }
            });
        }
    });

    contract_state_receiver
}

/// Sentinel address used when a participant's stored address cannot be parsed. Any value
/// from RFC 5737 TEST-NET-1 (`192.0.2.0/24`) is guaranteed unroutable, so the participant
/// is kept in the set but treated as unreachable rather than failing the whole conversion
/// and stalling every node.
const UNREACHABLE_PARTICIPANT_ADDRESS: &str = "192.0.2.1";

fn parse_participant_address(
    url: &str,
    port_override: Option<u16>,
) -> anyhow::Result<(String, u16)> {
    let parsed =
        Url::parse(url).with_context(|| format!("could not parse participant url {url}"))?;
    let Some(address) = parsed.host_str() else {
        anyhow::bail!("no host found in participant url {url}");
    };
    let Some(port) = port_override.or(parsed.port_or_known_default()) else {
        anyhow::bail!("no port found in participant url {url}");
    };
    Ok((address.to_string(), port))
}

pub fn convert_participant_infos(
    threshold_parameters: GovernanceThresholdParameters,
    port_override: Option<u16>,
) -> anyhow::Result<ParticipantsConfig> {
    let mut converted = Vec::new();
    for (account_id, id, info) in &threshold_parameters.participants.participants {
        let (address, port) = match parse_participant_address(&info.url, port_override) {
            Ok(address) => address,
            Err(error) => {
                tracing::warn!(
                    target: "mpc",
                    participant = %account_id,
                    url = %info.url,
                    %error,
                    "participant address unparseable; treating node as unreachable"
                );
                (
                    UNREACHABLE_PARTICIPANT_ADDRESS.to_string(),
                    port_override.unwrap_or(0),
                )
            }
        };

        let p2p_public_key = ed25519_dalek::VerifyingKey::try_from(&info.tls_public_key)
            .with_context(|| {
                format!("Invalid tls_public_key for peer: {:?}", info.tls_public_key)
            })?;

        let near_account_id: AccountId = account_id.clone();

        converted.push(ParticipantInfo {
            id: (*id).into(),
            address,
            port,
            p2p_public_key,
            near_account_id,
        });
    }
    Ok(ParticipantsConfig {
        participants: converted,
        threshold: threshold_parameters.threshold.0,
    })
}

#[cfg(test)]
pub mod test_utils {

    use crate::config::{ParticipantInfo, ParticipantsConfig};
    use crate::primitives::ParticipantId;
    use ed25519_dalek::SigningKey;
    use mpc_primitives::EpochId;
    use near_account_id::AccountId;
    use near_mpc_contract_interface::types::{
        AttemptId, DomainConfig, DomainId, DomainPurpose, KeyEventId, Protocol,
        ReconstructionThreshold,
    };
    use near_mpc_crypto_types::Keyset;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::collections::BTreeSet;

    use super::{
        ContractKeyEventInstance, ContractResharingState, ContractRunningState, ContractState,
    };

    impl ContractState {
        /// returns the participants of the current or prospective epoch
        pub fn get_current_or_prospective_participants(&self) -> Vec<ParticipantInfo> {
            match &self {
                ContractState::Invalid => vec![],
                ContractState::Initializing(initializing) => {
                    initializing.participants.participants.clone()
                }
                ContractState::Running(running) => running
                    .resharing_state
                    .clone()
                    .map(|resharing| resharing.new_participants.participants.clone())
                    .unwrap_or(running.participants.participants.clone()),
            }
        }
    }

    pub(crate) fn participant(
        id: u32,
        account: &str,
        address: &str,
        port: u16,
        key_seed: u64,
    ) -> ParticipantInfo {
        let signing_key = SigningKey::generate(&mut StdRng::seed_from_u64(key_seed));
        ParticipantInfo {
            id: ParticipantId::from_raw(id),
            address: address.to_string(),
            port,
            p2p_public_key: signing_key.verifying_key(),
            near_account_id: account.parse::<AccountId>().unwrap(),
        }
    }

    pub(crate) fn base_config() -> ParticipantsConfig {
        ParticipantsConfig {
            threshold: 2,
            participants: vec![
                participant(0, "alice.near", "alice.example.com", 8080, 1),
                participant(1, "bob.near", "bob.example.com", 8080, 2),
            ],
        }
    }

    pub(crate) fn me() -> AccountId {
        "alice.near".parse().unwrap()
    }

    pub(crate) fn running(participants: ParticipantsConfig, epoch: u64) -> ContractState {
        ContractState::Running(ContractRunningState {
            keyset: Keyset::new(EpochId::new(epoch), vec![]),
            domains: vec![],
            participants,
            resharing_state: None,
        })
    }

    /// A [`Running`] state with a resharing in progress whose prospective set is `new_participants`.
    pub(crate) fn resharing(
        participants: ParticipantsConfig,
        new_participants: ParticipantsConfig,
        epoch: u64,
    ) -> ContractState {
        let domain = DomainConfig {
            id: DomainId(0),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        };
        ContractState::Running(ContractRunningState {
            keyset: Keyset::new(EpochId::new(epoch), vec![]),
            domains: vec![domain.clone()],
            participants,
            resharing_state: Some(ContractResharingState {
                new_participants,
                reshared_keys: Keyset::new(EpochId::new(epoch), vec![]),
                key_event: ContractKeyEventInstance {
                    id: KeyEventId::new(EpochId::new(epoch), DomainId(0), AttemptId::new()),
                    domain,
                    started: false,
                    completed: BTreeSet::new(),
                    completed_domains: vec![],
                },
            }),
        })
    }
}
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{BlockHeight, ContractState};
    use crate::indexer::participants::{self, UNREACHABLE_PARTICIPANT_ADDRESS};
    use crate::providers::PublicKeyConversion;
    use mpc_contract::state::{self, ProtocolContractState as InternalContractState};
    use near_account_id::AccountId;
    use near_mpc_contract_interface::types::AccountId as DtoAccountId;
    use near_mpc_contract_interface::types::{
        GovernanceThreshold, GovernanceThresholdParameters, ParticipantId, ParticipantInfo,
        Participants, ProtocolContractState, ReconstructionThreshold,
    };
    use rand::{SeedableRng, rngs::StdRng};
    use std::collections::{BTreeMap, HashMap};

    use super::test_utils;

    fn create_participant_data_raw() -> Vec<(String, String, String)> {
        vec![
            (
                "multichain-node-dev-0.testnet".to_string(),
                "http://10.101.0.56:3000".to_string(),
                "ed25519:4upBpJYUrjPBzqNYaY8pvJGQtep7YMT3j9zRsopYQqfG".to_string(),
            ),
            (
                "multichain-node-dev-1.testnet".to_string(),
                "http://10.101.0.81:3000".to_string(),
                "ed25519:6sqMFXkswuH9b7Pnn6dGAy1vA1X3N2CSrKDDkdHzTcrv".to_string(),
            ),
            (
                "multichain-node-dev-2.testnet".to_string(),
                "http://10.101.0.57:3000".to_string(),
                "ed25519:Fru1RoC6dw1xY2J6C6ZSBUt5PEysxTLX2kDexxqoDN6k".to_string(),
            ),
        ]
    }

    fn create_dto_participants_from_raw(raw: Vec<(String, String, String)>) -> Participants {
        let mut entries: Vec<(DtoAccountId, ParticipantId, ParticipantInfo)> = Vec::new();

        // Sort by account_id to match contract behavior
        let mut sorted_raw = raw;
        sorted_raw.sort_by(|a, b| a.0.cmp(&b.0));

        for (i, (account_id, url, pk)) in sorted_raw.into_iter().enumerate() {
            entries.push((
                account_id.parse().unwrap(),
                ParticipantId(i as u32),
                ParticipantInfo {
                    url: url.try_into().unwrap(),
                    tls_public_key: pk.parse().unwrap(),
                },
            ));
        }
        let next_id = ParticipantId(entries.len() as u32);
        Participants {
            next_id,
            participants: entries,
        }
    }

    fn create_chain_participant_infos() -> Participants {
        create_dto_participants_from_raw(create_participant_data_raw())
    }

    // Check that the participant ids are assigned 0 to N-1 by AccountId order
    #[test]
    fn test_participant_ids() {
        let chain_infos = create_chain_participant_infos();
        let mut account_ids: Vec<AccountId> = vec![];
        let mut account_id_to_pk =
            HashMap::<AccountId, near_mpc_contract_interface::types::Ed25519PublicKey>::default();
        for (account_id, _, info) in &chain_infos.participants {
            account_ids.push(account_id.clone());
            account_id_to_pk.insert(account_id.clone(), info.tls_public_key.clone());
        }
        assert!(account_ids.is_sorted());
        let params = GovernanceThresholdParameters {
            participants: chain_infos.clone(),
            threshold: GovernanceThreshold(3),
        };

        let converted = participants::convert_participant_infos(params, None).unwrap();
        assert_eq!(converted.threshold, 3);
        for (i, p) in converted.participants.iter().enumerate() {
            assert!(p.near_account_id == account_ids[i]);
            let expected_pk: near_sdk::PublicKey = account_id_to_pk[&account_ids[i]].clone().into();
            assert!(p.p2p_public_key.to_near_sdk_public_key().unwrap() == expected_pk);
            let expected = chain_infos
                .participants
                .iter()
                .find(|(a_id, _, _)| *a_id == account_ids[i])
                .map(|(_, p_id, _)| *p_id)
                .unwrap();
            assert!(p.id.raw() == expected.0);
        }
    }

    // Check that the port override is applied
    #[test]
    fn test_port_override() {
        let chain_infos = create_chain_participant_infos();

        let params = GovernanceThresholdParameters {
            participants: chain_infos,
            threshold: GovernanceThreshold(3),
        };
        let converted = participants::convert_participant_infos(params.clone(), None)
            .unwrap()
            .participants;
        converted.into_iter().for_each(|p| assert!(p.port == 3000));

        let with_override = participants::convert_participant_infos(params, Some(443))
            .unwrap()
            .participants;
        with_override
            .into_iter()
            .for_each(|p| assert!(p.port == 443));
    }

    /// One participant's unparseable address must not fail the whole conversion: the entry
    /// is kept (so participant count / threshold stay consistent with the contract) but
    /// pointed at an unreachable sentinel address.
    #[test]
    fn convert_participant_infos__should_keep_unreachable_participant_when_address_unparseable() {
        // Given
        let mut entries = create_chain_participant_infos().participants;
        let original_count = entries.len();
        entries[0].2.url = "http://:3000".try_into().unwrap();
        let account = entries[0].0.clone();
        let params = GovernanceThresholdParameters {
            participants: Participants {
                next_id: ParticipantId(entries.len() as u32),
                participants: entries,
            },
            threshold: GovernanceThreshold(3),
        };

        // When
        let converted = participants::convert_participant_infos(params, None).unwrap();

        // Then
        assert_eq!(converted.participants.len(), original_count);
        let entry = converted
            .participants
            .iter()
            .find(|p| p.near_account_id == account)
            .unwrap();
        assert_eq!(entry.address, UNREACHABLE_PARTICIPANT_ADDRESS);
        assert_eq!(entry.port, 0);
    }

    /// `port_override` still applies to a participant whose address is unparseable.
    #[test]
    fn convert_participant_infos__should_apply_port_override_to_unreachable_participant() {
        // Given
        let mut entries = create_chain_participant_infos().participants;
        entries[0].2.url = "http://:3000".try_into().unwrap();
        let account = entries[0].0.clone();
        let params = GovernanceThresholdParameters {
            participants: Participants {
                next_id: ParticipantId(entries.len() as u32),
                participants: entries,
            },
            threshold: GovernanceThreshold(3),
        };

        // When
        let converted = participants::convert_participant_infos(params, Some(8080)).unwrap();

        // Then
        let entry = converted
            .participants
            .iter()
            .find(|p| p.near_account_id == account)
            .unwrap();
        assert_eq!(entry.address, UNREACHABLE_PARTICIPANT_ADDRESS);
        assert_eq!(entry.port, 8080);
    }

    #[test]
    fn from_contract_state__should_override_resharing_key_threshold_from_per_domain_thresholds() {
        // Given a resharing state where the threshold update travels only in
        // per_domain_thresholds; the contract leaves resharing_key at the old threshold.
        let mut rng = StdRng::seed_from_u64(42);
        let (_, mut resharing) = state::test_utils::gen_resharing_state(1, &mut rng);
        let domain_id = resharing.resharing_key.domain().id;
        let old_threshold = resharing.resharing_key.domain().reconstruction_threshold;
        let new_threshold = ReconstructionThreshold::new(old_threshold.value() + 1);
        resharing.per_domain_thresholds = BTreeMap::from([(domain_id, new_threshold)]);
        let dto: ProtocolContractState = InternalContractState::Resharing(resharing).into();

        // When converting the on-chain state into the node's representation.
        let state = ContractState::from_contract_state(&dto, BlockHeight::new(0), None).unwrap();

        // Then the resharing key event carries the new threshold, and the previous
        // registry (old side of the reshare) keeps the old threshold.
        let ContractState::Running(running) = state else {
            panic!("resharing maps to a running state with resharing_state populated");
        };
        let resharing_state = running.resharing_state.expect("resharing state present");
        assert_eq!(
            resharing_state.key_event.domain.reconstruction_threshold,
            new_threshold
        );
        assert_eq!(
            running
                .domains
                .iter()
                .find(|d| d.id == domain_id)
                .unwrap()
                .reconstruction_threshold,
            old_threshold
        );
    }

    #[test]
    fn from_contract_state__should_keep_resharing_key_threshold_when_no_update_present() {
        // Given a resharing state with no per-domain threshold updates.
        let mut rng = StdRng::seed_from_u64(42);
        let (_, resharing) = state::test_utils::gen_resharing_state(1, &mut rng);
        let old_threshold = resharing.resharing_key.domain().reconstruction_threshold;
        assert!(resharing.per_domain_thresholds.is_empty());
        let dto: ProtocolContractState = InternalContractState::Resharing(resharing).into();

        // When converting the on-chain state.
        let state = ContractState::from_contract_state(&dto, BlockHeight::new(0), None).unwrap();

        // Then the resharing key event keeps the existing threshold.
        let ContractState::Running(running) = state else {
            panic!("resharing maps to a running state with resharing_state populated");
        };
        let resharing_state = running.resharing_state.expect("resharing state present");
        assert_eq!(
            resharing_state.key_event.domain.reconstruction_threshold,
            old_threshold
        );
    }

    #[test]
    fn mesh_participants__should_return_new_participants_during_resharing() {
        // Given
        let mut new_participants = test_utils::base_config();
        new_participants.participants.push(test_utils::participant(
            2,
            "carol.near",
            "carol.example.com",
            7000,
            3,
        ));
        let state = test_utils::resharing(test_utils::base_config(), new_participants.clone(), 5);

        // When / Then
        assert_eq!(state.mesh_participants(), Some(&new_participants));
    }
}
