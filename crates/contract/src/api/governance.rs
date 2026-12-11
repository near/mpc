//! Governance votes over the participant set and the domain registry.

use crate::dto_mapping::{IntoInterfaceType, TryIntoContractType};
use crate::errors::{Error, InvalidParameters};
use crate::primitives::thresholds::{GovernanceThreshold, ProposedGovernanceThresholdParameters};
use crate::state::ProtocolContractState;
use crate::tee::tee_state::TeeValidationResult;
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::{env, log, near};
use std::time::Duration;

#[near]
impl MpcContract {
    #[expect(rustdoc::private_intra_doc_links)]
    /// Propose new parameters for the MPC network: participants, governance
    /// threshold, and optional per-domain
    /// [`ReconstructionThreshold`](near_mpc_contract_interface::types::ReconstructionThreshold) updates
    /// (empty map keeps the current ones), applied on resharing completion.
    /// Only current participants vote, including those the proposal would remove; accounts it
    /// would add cannot. Once the governance threshold of current participants voted for the exact
    /// same proposal, this will transition the contract into the Resharing state.
    ///
    /// The epoch_id must be equal to 1 plus the current epoch ID (if Running) or prospective epoch
    /// ID (if Resharing). Otherwise the vote is ignored. This is to prevent late transactions from
    /// accidentally voting on outdated proposals.
    ///
    /// Like the other governance voting methods, this must be called directly from the
    /// participant's own NEAR account: [`assert_caller_is_signer()`](MpcContract::assert_caller_is_signer) requires
    /// `signer_account_id == predecessor_account_id`, so calls forwarded through another
    /// contract are rejected.
    #[handle_result]
    pub fn vote_new_parameters(
        &mut self,
        prospective_epoch_id: dtos::EpochId,
        proposal: dtos::ProposedGovernanceThresholdParameters,
    ) -> Result<(), Error> {
        Self::assert_caller_is_signer();
        let proposal: ProposedGovernanceThresholdParameters = proposal.try_into_contract_type()?;
        log!(
            "vote_new_parameters: signer={}, proposal={:?}",
            env::signer_account_id(),
            proposal,
        );

        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);

        let validation_result = self
            .tee_state
            .reverify_participants(proposal.participants(), tee_upgrade_deadline_duration);

        match validation_result {
            TeeValidationResult::Full => {
                if let Some(new_state) = self.protocol_state.vote_new_parameters(
                    prospective_epoch_id,
                    &proposal,
                    &mut self.parameters_votes,
                )? {
                    self.protocol_state = new_state;
                }
                // Without domains the proposal applies directly; drop votes of dropped participants.
                if let ProtocolContractState::Running(state) = &self.protocol_state {
                    let participants = state.parameters.participants();
                    self.add_domains_votes
                        .retain_votes(|p| participants.is_participant(p));
                }
                Ok(())
            }
            TeeValidationResult::Partial {
                participants_with_invalid_attestation,
            } => Err(InvalidParameters::InvalidTeeRemoteAttestation {
                reason: format!(
                    "The following participants have invalid TEE status: {:?}",
                    participants_with_invalid_attestation
                ),
            }
            .into()),
        }
    }

    /// Propose adding a new set of domains for the MPC network.
    /// Once every participant has voted for the exact same proposal, this will transition
    /// the contract into the Initializing state to generate keys for the new domains.
    ///
    /// The specified list of domains must have increasing and contiguous IDs, and the first ID
    /// must be the same as the `next_domain_id` returned by state().
    #[handle_result]
    pub fn vote_add_domains(&mut self, domains: Vec<dtos::DomainConfig>) -> Result<(), Error> {
        Self::assert_caller_is_signer();
        log!(
            "vote_add_domains: signer={}, domains={:?}",
            env::signer_account_id(),
            domains,
        );

        if let Some(new_state) = self
            .protocol_state
            .vote_add_domains(domains, &mut self.add_domains_votes)?
        {
            self.protocol_state = new_state;
            self.parameters_votes.clear();
        }
        Ok(())
    }

    /// Returns the pending `vote_new_parameters` votes, keyed by proposal hash.
    pub fn parameters_votes(&self) -> dtos::GovernanceThresholdParametersVotes {
        (&self.parameters_votes).into_dto_type()
    }

    pub fn add_domains_votes(&self) -> dtos::AddDomainsVotes {
        (&self.add_domains_votes).into_dto_type()
    }
}

impl MpcContract {
    pub(crate) fn threshold(&self) -> Result<GovernanceThreshold, Error> {
        self.protocol_state.threshold()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::errors::{DomainError, InvalidCandidateSet, InvalidState, InvalidThreshold};
    use crate::primitives::key_state::{AttemptId, EpochId, KeyEventId};
    use crate::primitives::participants::Participants;
    use crate::primitives::proposal_hash::ToProposalHash;
    use crate::primitives::test_utils;
    use crate::primitives::thresholds::GovernanceThresholdParameters;
    use crate::state::key_event::tests;
    use crate::tee::tee_state::TeeState;
    use crate::tee::test_utils::Environment;
    use dtos::{DomainId, ParticipantCount, Protocol, ReconstructionThreshold};
    use near_mpc_contract_interface::types::DomainPurpose;
    use near_sdk::AccountId;
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::{
        assert_matches,
        collections::{BTreeMap, BTreeSet},
    };

    /// The epoch a newly set up running contract reshares into.
    const RESHARING_EPOCH_ID: EpochId = EpochId::new(1);

    fn running_contract(
        rng: &mut impl rand::RngExt,
    ) -> (MpcContract, Participants, AccountId, DomainId) {
        let threshold = 2;
        setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(threshold),
            ReconstructionThreshold::new(threshold),
            rng,
        )
    }

    /// A proposal keeping the current participants and threshold, which only refreshes the keys.
    fn key_refresh(contract: &MpcContract) -> ProposedGovernanceThresholdParameters {
        ProposedGovernanceThresholdParameters::new(
            contract
                .protocol_state
                .threshold_parameters_or_panic()
                .clone(),
            BTreeMap::new(),
        )
    }

    fn reshare_keeping_parameters(contract: &mut MpcContract) {
        let proposal = key_refresh(contract);
        api::test_utils::vote_into_resharing(contract, &proposal);
    }

    fn vote_domains(
        contract: &mut MpcContract,
        signer: &AccountId,
        domains: &[dtos::DomainConfig],
        rng: &mut impl rand::RngExt,
    ) -> Result<(), Error> {
        Environment::new(Some(0), Some(signer.clone()), None, rng);
        contract.vote_add_domains(domains.to_vec())
    }

    /// Test that [`MpcContract::vote_new_parameters`] succeeds when all participants
    /// submit valid TEE attestations. This tests the scenario where all participants successfully
    /// submit valid attestations through [`MpcContract::submit_participant_info`],
    /// resulting in a valid TEE status for all participants.
    #[test]
    fn test_vote_new_parameters_succeeds_when_all_participants_have_valid_tee() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, first_participant_id) =
            api::test_utils::setup_tee_test_contract(3, 2, &mut rng);

        // Submit valid attestations for all participants
        api::test_utils::submit_valid_attestations(&mut contract, &participants, &[0, 1, 2]);

        // This should succeed because all participants now have valid TEE status
        let proposal = key_refresh(&contract);
        let result = api::test_utils::vote_params(&mut contract, &first_participant_id, &proposal);
        assert!(
            result.is_ok(),
            "Should succeed when all participants have valid TEE status"
        );
    }

    /// Test that attempts to submit invalid attestations are rejected by
    /// [`MpcContract::submit_participant_info`]. This test demonstrates that
    /// participants cannot have Invalid TEE status because the contract proactively rejects
    /// invalid attestations at submission time. The 4th participant tries to submit an invalid
    /// attestation but is rejected, keeping the attestation it submitted right after
    /// initialization, which combined with valid participants still allows successful voting.
    #[test]
    fn test_vote_new_parameters_succeeds_after_invalid_attestation_rejected() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, first_participant_id) =
            api::test_utils::setup_tee_test_contract(4, 3, &mut rng);

        // Submit valid attestations for first 3 participants
        api::test_utils::submit_valid_attestations(&mut contract, &participants, &[0, 1, 2]);

        // Try to submit invalid attestation for the 4th participant
        let participant_index = 3;
        let result = api::test_utils::submit_attestation(
            &mut contract,
            &participants,
            participant_index,
            false,
        );
        assert!(
            result.is_err(),
            "Invalid attestation should be rejected by submit_participant_info"
        );

        if let Err(error) = result {
            let error_string = error.to_string();
            assert!(
                error_string.contains("failed verification"),
                "Error should mention attestation verification failure, got: {}",
                error_string
            );
        }

        let proposal = key_refresh(&contract);
        let result = api::test_utils::vote_params(&mut contract, &first_participant_id, &proposal);
        assert!(
            result.is_ok(),
            "Should succeed when the rejected submission leaves the initial attestation in place"
        );
    }

    #[rstest]
    fn vote_new_parameters__should_reject_a_participant_without_its_own_node(
        #[values(api::test_utils::running_state, api::test_utils::resharing_state)]
        gen_protocol_state: fn(&mut StdRng) -> ProtocolContractState,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let protocol_state = gen_protocol_state(&mut rng);
        let mut contract = MpcContract::new_from_protocol_state(protocol_state);
        let parameters = contract
            .protocol_state
            .threshold_parameters_or_panic()
            .clone();
        contract.tee_state =
            TeeState::with_mocked_participant_attestations(parameters.participants(), &mut rng);
        let mut participants = parameters.participants().clone();
        participants.add_random_participants_till_n(participants.len() + 1, &mut rng);
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, parameters.threshold()).unwrap(),
            BTreeMap::new(),
        );
        let voter = parameters.participants().participants()[0].0.clone();
        let state_before = contract.state();

        // When
        let result = api::test_utils::vote_params(&mut contract, &voter, &proposal);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidParameters(
                InvalidParameters::InvalidTeeRemoteAttestation { .. }
            ))
        );
        assert_eq!(contract.state(), state_before);
    }

    /// Builds a Running contract with `num_participants` participants, the given
    /// governance threshold, and a single CaitSith [`Sign`] domain with the given
    /// reconstruction threshold.
    fn setup_running_contract_with_domain(
        num_participants: usize,
        governance_threshold: GovernanceThreshold,
        reconstruction_threshold: ReconstructionThreshold,
        rng: &mut impl rand::RngExt,
    ) -> (MpcContract, Participants, AccountId, DomainId) {
        let participants = test_utils::gen_participants(num_participants, rng);
        let first_participant_id = participants.participants()[0].0.clone();
        let parameters =
            GovernanceThresholdParameters::new(participants.clone(), governance_threshold).unwrap();
        let domain_id = DomainId::default();
        let mut contract = api::test_utils::init_running_with_domain(
            &parameters,
            dtos::DomainConfig {
                id: domain_id,
                protocol: Protocol::CaitSith,
                reconstruction_threshold,
                purpose: DomainPurpose::Sign,
            },
        );
        api::test_utils::prepay_and_attest_all_participants(&mut contract, rng);
        (contract, participants, first_participant_id, domain_id)
    }

    #[test]
    fn vote_new_parameters__should_reject_when_per_domain_threshold_exceeds_participants() {
        // Given: a Running contract with 3 participants and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal raising that domain's reconstruction threshold to 4.
        let mut per_domain = BTreeMap::new();
        per_domain.insert(domain_id, ReconstructionThreshold::new(4));
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(2)).unwrap(),
            per_domain,
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: 4 > 3 participants, so the guard rejects it.
        assert_eq!(
            result.unwrap_err(),
            Error::DomainError(DomainError::ReconstructionThresholdExceedsParticipants {
                reconstruction_threshold: 4,
                participants: ParticipantCount::new(3),
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_when_shrinking_below_governance_threshold() {
        // Given: a Running contract with 4 participants and a GovernanceThreshold of 3.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            4,
            GovernanceThreshold::new(3),
            ReconstructionThreshold::new(3),
            &mut rng,
        );
        // ...and a proposal that shrinks the participant set to 2 without touching
        // the per-domain thresholds.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(
                participants.subset(0..2),
                GovernanceThreshold::new(2),
            )
            .unwrap(),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the candidate-set guard rejects the proposal first, because only 2
        // old participants remain — fewer than the GovernanceThreshold of 3. (Under
        // the GovernanceThreshold >= max(ReconstructionThreshold) invariant this guard
        // always fires before any per-domain ReconstructionThreshold check could.)
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidCandidateSet(InvalidCandidateSet::InsufficientOldParticipants)
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_when_governance_threshold_exceeds_participants() {
        // Given: a Running contract with 3 participants and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal whose governance threshold (4) exceeds the participant set.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new_unvalidated(
                participants,
                GovernanceThreshold::new(4),
            ),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then
        assert_eq!(
            result.unwrap_err(),
            Error::InvalidThreshold(InvalidThreshold::MaxRequirementFailed {
                max: ParticipantCount::new(3),
                found: 4
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_accept_per_domain_threshold_within_participant_count() {
        // Given: a Running contract with 5 participants (GovernanceThreshold 4) and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            5,
            GovernanceThreshold::new(4),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal raising the domain's reconstruction threshold to 4,
        // which fits the 5 participants and does not exceed the GovernanceThreshold.
        let mut per_domain = BTreeMap::new();
        per_domain.insert(domain_id, ReconstructionThreshold::new(4));
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(4)).unwrap(),
            per_domain,
        );

        // When: a single participant votes (no transition yet).
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the guard passes and the vote is recorded.
        assert_matches!(result, Ok(()));
    }

    #[test]
    fn vote_new_parameters__should_reject_governance_below_max_reconstruction() {
        // Given: a Running contract with 5 participants, GovernanceThreshold 4, and a
        // domain whose reconstruction threshold is 4.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            5,
            GovernanceThreshold::new(4),
            ReconstructionThreshold::new(4),
            &mut rng,
        );
        // ...and a proposal lowering the GovernanceThreshold to 3 (valid on its own)
        // while the domain keeps its reconstruction threshold of 4.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(3)).unwrap(),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the GovernanceThreshold (3) would fall below the domain's
        // reconstruction threshold (4), so the proposal is rejected.
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidThreshold(InvalidThreshold::BelowReconstructionThreshold {
                reconstruction_threshold: 4,
                governance_threshold: 3,
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_a_caller_that_is_not_a_participant() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, _, _) = running_contract(&mut rng);
        let proposal = key_refresh(&contract);
        assert_matches!(
            contract.tee_state.reverify_participants(
                proposal.participants(),
                Duration::from_secs(contract.config.tee_upgrade_deadline_duration_seconds),
            ),
            TeeValidationResult::Full
        );
        let outsider: AccountId = "outsider.near".parse().unwrap();

        // When
        let result = api::test_utils::vote_params(&mut contract, &outsider, &proposal);

        // Then
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidState(InvalidState::NotParticipant { account_id }) if account_id == outsider
        );
        // Check that vote was not accepted.
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert!(contract.parameters_votes.is_empty());
    }

    #[test]
    fn vote_add_domains__should_clear_pending_votes_on_transition() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _) = running_contract(&mut rng);
        let proposal = key_refresh(&contract);
        api::test_utils::vote_params(&mut contract, &signer, &proposal).unwrap();
        assert!(!contract.parameters_votes.is_empty());
        let domains =
            test_utils::gen_domains_to_add(contract.protocol_state.domain_registry().unwrap(), 1);

        // When
        for (account_id, _, _) in participants.participants() {
            vote_domains(&mut contract, account_id, &domains, &mut rng).unwrap();
        }

        // Then
        assert_matches!(
            &contract.protocol_state,
            ProtocolContractState::Initializing(_)
        );
        assert!(contract.parameters_votes.is_empty());
        assert!(contract.add_domains_votes.is_empty());
    }

    #[test]
    fn vote_reshared__should_retain_add_domains_votes_of_current_participants() {
        // Given: an add-domains vote is pending when a key refresh starts
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _) = running_contract(&mut rng);
        let domains =
            test_utils::gen_domains_to_add(contract.protocol_state.domain_registry().unwrap(), 1);
        vote_domains(&mut contract, &signer, &domains, &mut rng).unwrap();
        reshare_keeping_parameters(&mut contract);

        // When: the resharing completes with the same participants
        complete_resharing(&mut contract, &mut rng);

        // Then
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        let voter = test_utils::authenticate_as(&signer, &participants);
        assert_eq!(
            contract.add_domains_votes.all(),
            BTreeMap::from([(domains.to_proposal_hash(), BTreeSet::from([voter]))])
        );
    }

    #[test]
    fn vote_new_parameters__should_drop_add_domains_votes_of_removed_participants_without_domains()
    {
        // Given: a contract without domains, where the participant to remove voted to add one
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _) =
            api::test_utils::setup_tee_test_contract(3, 2, &mut rng);
        let (removed, _, _) = &participants.participants()[2];
        let domains =
            test_utils::gen_domains_to_add(contract.protocol_state.domain_registry().unwrap(), 1);
        vote_domains(&mut contract, removed, &domains, &mut rng).unwrap();
        assert!(!contract.add_domains_votes.is_empty());
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(
                participants.subset(0..2),
                GovernanceThreshold::new(2),
            )
            .unwrap(),
            BTreeMap::new(),
        );

        // When: the governance threshold accepts the new participant set
        for (account_id, _, _) in participants.participants().iter().take(2) {
            api::test_utils::vote_params(&mut contract, account_id, &proposal).unwrap();
        }

        // Then: the proposal applied in place
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert_eq!(contract.protocol_state.active_participants().len(), 2);
        assert!(contract.add_domains_votes.is_empty());
    }

    /// Installs a context where `account_id` calls as an attested participant, signing with the
    /// account key of its attested node.
    fn attested_context(
        contract: &MpcContract,
        participants: &Participants,
        account_id: &AccountId,
        rng: &mut impl rand::RngExt,
    ) {
        let info = participants.info(account_id).unwrap();
        Environment::new(Some(0), Some(account_id.clone()), None, rng).set_pk(
            api::test_utils::must_get_attested_signer_key(contract, &info.tls_public_key),
        );
    }

    /// Completes the resharing of a contract with a single domain.
    fn complete_resharing(contract: &mut MpcContract, rng: &mut impl rand::RngExt) {
        let ProtocolContractState::Resharing(resharing) = &contract.protocol_state else {
            panic!("expected Resharing state");
        };
        let key_event = &resharing.resharing_key;
        let participants = key_event.proposed_parameters().participants().clone();
        let (leader, _) = tests::find_leader(key_event);
        let key_event_id = KeyEventId {
            attempt_id: AttemptId::new(),
            domain_id: key_event.domain_id(),
            epoch_id: key_event.epoch_id(),
        };
        attested_context(contract, &participants, &leader, rng);
        contract.start_reshare_instance(key_event_id).unwrap();
        for (account_id, _, _) in participants.participants() {
            attested_context(contract, &participants, account_id, rng);
            contract.vote_reshared(key_event_id).unwrap();
        }
    }

    #[rstest]
    #[case::running(|_: &mut MpcContract| {}, RESHARING_EPOCH_ID)]
    #[case::resharing(reshare_keeping_parameters, RESHARING_EPOCH_ID.next())]
    fn parameters_votes__should_report_pending_votes_by_proposal_hash(
        #[case] enter_state: fn(&mut MpcContract),
        #[case] prospective_epoch_id: EpochId,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, voter, _) = running_contract(&mut rng);
        enter_state(&mut contract);
        let proposal = key_refresh(&contract);
        let state_before = contract.state();
        Environment::new(Some(0), Some(voter.clone()), None, &mut rng);

        // When
        contract
            .vote_new_parameters(prospective_epoch_id, (&proposal).into_dto_type())
            .unwrap();

        // Then
        assert_eq!(contract.state(), state_before);
        let expected = dtos::GovernanceThresholdParametersVotes(BTreeMap::from([(
            proposal.to_proposal_hash(),
            BTreeSet::from([dtos::AuthenticatedAccountId(voter)]),
        )]));
        assert_eq!(contract.parameters_votes(), expected);
    }

    #[rstest]
    #[case::running(|_: &mut MpcContract| {})]
    #[case::resharing(reshare_keeping_parameters)]
    fn add_domains_votes__should_report_pending_votes_by_proposal_hash(
        #[case] enter_state: fn(&mut MpcContract),
    ) {
        // Given: the last participant proposes the others' domain under another protocol
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _, _) = running_contract(&mut rng);
        let domains =
            test_utils::gen_domains_to_add(contract.protocol_state.domain_registry().unwrap(), 1);
        let [caitsith, frost] = [Protocol::CaitSith, Protocol::Frost].map(|protocol| {
            vec![dtos::DomainConfig {
                protocol,
                ..domains[0].clone()
            }]
        });
        let (last, others) = participants.participants().split_last().unwrap();
        for (account_id, _, _) in others {
            vote_domains(&mut contract, account_id, &caitsith, &mut rng).unwrap();
        }
        vote_domains(&mut contract, &last.0, &frost, &mut rng).unwrap();
        enter_state(&mut contract);

        // When
        let votes = contract.add_domains_votes();

        // Then
        let expected = dtos::AddDomainsVotes(BTreeMap::from([
            (
                caitsith.to_proposal_hash(),
                others
                    .iter()
                    .map(|(_, id, _)| dtos::AuthenticatedParticipantId(*id))
                    .collect(),
            ),
            (
                frost.to_proposal_hash(),
                BTreeSet::from([dtos::AuthenticatedParticipantId(last.1)]),
            ),
        ]));
        assert_eq!(votes, expected);
    }

    #[test]
    fn vote_reshared__should_clear_pending_parameter_votes_on_transition() {
        // Given: a Resharing contract holding a pending re-proposal vote
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, voter, _) = running_contract(&mut rng);
        reshare_keeping_parameters(&mut contract);
        let proposal = key_refresh(&contract);
        contract.parameters_votes.vote(
            &proposal,
            test_utils::authenticate_account_as(&voter, &participants),
            contract.protocol_state.threshold_parameters_or_panic(),
        );
        assert!(!contract.parameters_votes.is_empty());

        // When: the resharing completes
        complete_resharing(&mut contract, &mut rng);

        // Then
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert!(contract.parameters_votes.is_empty());
    }

    #[rstest]
    #[case::vote_new_parameters(|contract: &mut MpcContract| {
        let proposal = key_refresh(contract);
        let epoch_id = contract.protocol_state.current_epoch().next();
        contract.vote_new_parameters(epoch_id, (&proposal).into_dto_type())
    })]
    #[case::vote_add_domains(|contract: &mut MpcContract| contract.vote_add_domains(vec![]))]
    #[should_panic(expected = "Caller must be the signer account")]
    fn vote__should_panic_when_predecessor_differs_from_signer(
        #[case] vote: fn(&mut MpcContract) -> Result<(), Error>,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut contract =
            api::test_utils::running_contract_called_by_participant_via_forwarder(&mut rng);

        // When / Then
        vote(&mut contract).expect("expected panic when predecessor != signer");
    }
}
