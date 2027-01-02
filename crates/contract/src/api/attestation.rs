//! TEE attestation lifecycle

use crate::dto_mapping::{IntoInterfaceType, TryIntoContractType};
use crate::errors::{Error, InvalidParameters, InvalidState, TeeError};
use crate::state::ProtocolContractState;
use crate::tee::tee_state::{AttestationSubmissionError, Node, TeeValidationResult};
use crate::tee::verification_context::VerificationContext;
use crate::{MpcContract, MpcContractExt};
use mpc_attestation::attestation::{Attestation, DstackAttestation};
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::{
    AccountId, Gas, NearToken, Promise, PromiseError, PromiseOrValue, env, ext_contract, log, near,
};
use std::time::Duration;
use tee_verifier_interface::{
    Collateral, CollateralDates, QuoteBytes, VerificationResultWithCollateralDates, VerifiedReport,
};

#[ext_contract(ext_tee_verifier)]
pub trait TeeVerifier {
    #[result_serializer(borsh)]
    fn verify_quote_with_collateral_dates(
        &self,
        #[serializer(borsh)] quote: QuoteBytes,
        #[serializer(borsh)] collateral: Collateral,
    ) -> VerificationResultWithCollateralDates;
}

#[near]
impl MpcContract {
    pub fn available_attestation_grants(&self, account_id: AccountId) -> u32 {
        self.grants_for(&account_id)
    }

    fn grants_for(&self, account_id: &AccountId) -> u32 {
        self.available_attestation_grants
            .get(account_id)
            .copied()
            .unwrap_or(0)
    }

    /// Buys `grants` attestation-storage grants for `account_id`.
    ///
    /// Permissionless, which is what lets an operator fund a node whose function-call key
    /// cannot attach a deposit. Requires exactly the fee times `grants`; no refunds, no
    /// withdrawal.
    #[payable]
    #[handle_result]
    pub fn prepay_attestation_storage(
        &mut self,
        account_id: AccountId,
        grants: u32,
    ) -> Result<(), Error> {
        if grants == 0 {
            return Err(InvalidParameters::MalformedPayload {
                reason: "grants must be greater than zero".to_string(),
            }
            .into());
        }

        let required = self
            .attestation_storage_fee()
            .as_yoctonear()
            .checked_mul(u128::from(grants))
            .ok_or(InvalidParameters::MalformedPayload {
                reason: "requested grants overflow the fee calculation".to_string(),
            })?;
        let attached = env::attached_deposit().as_yoctonear();
        if attached != required {
            return Err(InvalidParameters::UnexpectedDeposit { attached, required }.into());
        }

        let available = self.grants_for(&account_id);
        let credited =
            available
                .checked_add(grants)
                .ok_or(InvalidParameters::MalformedPayload {
                    reason: "grant counter would overflow".to_string(),
                })?;
        self.available_attestation_grants
            .insert(account_id.clone(), credited);

        Ok(())
    }

    /// Submit a TEE attestation for a current or prospective participant.
    ///
    /// - [`Attestation::Mock`] is verified synchronously.
    /// - [`Attestation::Dstack`] is verified asynchronously via a cross-contract
    ///   `verify_quote_with_collateral_dates` call, with [`Self::resolve_verification`]
    ///   chained as its callback to run the post-DCAP checks and store the attestation.
    ///
    /// A node submits with no deposit via its function-call access key. Storing a *new* entry
    /// consumes one attestation-storage grant, prepaid for the node's account by whoever
    /// onboards it; a re-attestation under a key the account already owns consumes none.
    ///
    /// A contract that is not accepting requests resumes once a stored attestation leaves every
    /// participant with an accepted TEE state.
    ///
    /// Fails with [`AttestationSubmissionError::TlsKeyOwnedByOtherAccount`]
    /// if the node stored under the TLS key belongs to another account, or another participant
    /// uses the TLS key.
    #[handle_result]
    pub fn submit_participant_info(
        &mut self,
        proposed_participant_attestation: dtos::Attestation,
        tls_public_key: dtos::Ed25519PublicKey,
    ) -> Result<PromiseOrValue<()>, Error> {
        let proposed_participant_attestation =
            proposed_participant_attestation.try_into_contract_type()?;

        let account_key = env::signer_account_pk();
        let account_id = Self::assert_caller_is_signer();

        log!(
            "submit_participant_info: signer={}, proposed_participant_attestation={:?}, account_key={:?}",
            account_id,
            proposed_participant_attestation,
            account_key
        );

        // The node always signs submissions with an Ed25519 key
        // (`near_signer_key`), so the signer key here is Ed25519 in practice.
        // Reject non-Ed25519 signer keys rather than silently storing a value
        // the node's later transactions could never match.
        let account_public_key = dtos::Ed25519PublicKey::try_from(&account_key).map_err(|_| {
            InvalidParameters::InvalidTeeRemoteAttestation {
                reason: "signer account key must be Ed25519".to_string(),
            }
        })?;

        let node = dtos::NodeInfo {
            account_id: account_id.clone(),
            tls_public_key,
            account_public_key,
        };

        // Before any verification: an ungranted or unauthorised submission stops here.
        self.assert_attestation_submission_allowed(&node.account_id, &node.tls_public_key)?;

        match proposed_participant_attestation {
            Attestation::Mock(mock) => {
                let tee_upgrade_deadline_duration =
                    Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);
                let is_new_node = self.tee_state.verify_and_store_mock(
                    node,
                    mock,
                    tee_upgrade_deadline_duration,
                )?;
                if is_new_node {
                    self.consume_attestation_storage_grant(&account_id);
                }
                self.resume_if_all_participants_attested();

                Ok(PromiseOrValue::Value(()))
            }
            Attestation::Dstack(attestation) => Ok(PromiseOrValue::Promise(
                self.submit_dstack_attestation(node, attestation),
            )),
        }
    }

    /// Read from `config()` by operators; deliberately not its own view.
    fn attestation_storage_fee(&self) -> NearToken {
        NearToken::from_millinear(u128::from(self.config.attestation_storage_fee_millinear))
    }

    fn assert_attestation_submission_allowed(
        &self,
        account_id: &AccountId,
        tls_public_key: &dtos::Ed25519PublicKey,
    ) -> Result<(), Error> {
        self.tee_state
            .assert_tls_key_claimable(account_id, tls_public_key)?;
        // TODO(#823): remove once mock attestations are gone. An initial participant has no node
        // until its first attestation, so until then only the participant set reserves its TLS key.
        if self
            .protocol_state
            .active_participants()
            .account_with_tls_key(tls_public_key)
            .is_some_and(|owner| owner != account_id)
        {
            return Err(AttestationSubmissionError::TlsKeyOwnedByOtherAccount.into());
        }
        let is_reattestation = self.tee_state.node_of(account_id, tls_public_key).is_some();
        if !is_reattestation && self.grants_for(account_id) == 0 {
            return Err(InvalidParameters::NoAttestationStorageGrant {
                account_id: account_id.to_string(),
            }
            .into());
        }
        Ok(())
    }

    /// Consumes one grant for `account_id`.
    fn consume_attestation_storage_grant(&mut self, account_id: &AccountId) {
        let remaining = self
            .grants_for(account_id)
            .checked_sub(1)
            .expect("caller must establish an available grant before consuming one");
        if remaining == 0 {
            self.available_attestation_grants.remove(account_id);
        } else {
            self.available_attestation_grants
                .insert(account_id.clone(), remaining);
        }
    }

    /// Starts accepting requests if the contract is Running and every participant has a valid
    /// attestation.
    fn resume_if_all_participants_attested(&mut self) {
        if self.accept_requests {
            return;
        }
        let ProtocolContractState::Running(running_state) = &self.protocol_state else {
            return;
        };
        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);
        let validation = self
            .tee_state
            .reverify_participants(running_state.participants(), tee_upgrade_deadline_duration);
        if matches!(validation, TeeValidationResult::Full) {
            self.accept_requests = true;
            log!("All participants have an accepted Tee status");
        }
    }

    fn return_attestation_storage_grant(&mut self, account_id: &AccountId) {
        let available = self.grants_for(account_id);
        // Checked, not saturating: at `u32::MAX` a returned grant would be dropped silently.
        let Some(returned) = available.checked_add(1) else {
            log!("grant counter for {account_id} is saturated; not returning a grant");
            return;
        };
        self.available_attestation_grants
            .insert(account_id.clone(), returned);
    }

    /// Async [`Attestation::Dstack`] submission: spawns a promise calling
    /// `verify_quote_with_collateral_dates` on the trusted verifier contract, with
    /// [`Self::resolve_verification`] chained as its callback.
    fn submit_dstack_attestation(
        &mut self,
        node: dtos::NodeInfo,
        attestation: DstackAttestation,
    ) -> Promise {
        ext_tee_verifier::ext(self.tee_verifier_account_id.clone())
            .with_static_gas(Gas::from_tgas(self.config.verifier_tera_gas))
            .with_unused_gas_weight(0)
            .verify_quote_with_collateral_dates(attestation.quote, attestation.collateral)
            .then(
                Self::ext_self()
                    .with_static_gas(Gas::from_tgas(self.config.resolve_verification_tera_gas))
                    .resolve_verification(VerificationContext {
                        node,
                        tcb_info: attestation.tcb_info,
                    }),
            )
    }

    pub fn get_attestation(
        &self,
        tls_public_key: dtos::Ed25519PublicKey,
    ) -> Option<dtos::StoredAttestation> {
        self.tee_state
            .nodes
            .get(&tls_public_key)
            .map(IntoInterfaceType::into_dto_type)
    }

    /// Returns every stored node, including nodes of accounts that are not participants.
    pub fn get_tee_accounts(&self) -> Vec<dtos::NodeInfo> {
        log!("get_tee_accounts");
        self.tee_state.get_tee_accounts()
    }

    /// Verifies whether every current participant has an accepted TEE state and returns the
    /// result. While one does not, the contract stops accepting new signature requests or
    /// responses, unless [`dtos::Config::enforce_attested_connections`] is set. No participant is
    /// removed: requests resume once every participant has an accepted TEE state again, or once a
    /// vote replaces the participant set.
    /// Also retires launcher hashes that no current participant uses (see
    /// [`dtos::Config::launcher_hash_unused_ttl_seconds`]).
    #[handle_result]
    pub fn verify_tee(&mut self) -> Result<bool, Error> {
        log!("verify_tee: signer={}", env::signer_account_id());
        // Caller must be a participant (node or operator).
        self.voter_or_panic();
        let ProtocolContractState::Running(running_state) = &self.protocol_state else {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        };
        let participants = running_state.participants();

        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);
        let launcher_unused_ttl = Duration::from_secs(self.config.launcher_hash_unused_ttl_seconds);

        self.tee_state
            .remove_unused_launchers(participants, launcher_unused_ttl);

        match self
            .tee_state
            .reverify_participants(participants, tee_upgrade_deadline_duration)
        {
            TeeValidationResult::Full => {
                self.accept_requests = true;
                log!("All participants have an accepted Tee status");
                Ok(true)
            }
            TeeValidationResult::Partial { .. } => {
                self.accept_requests = false;
                log!("Not all participants have an accepted Tee status");
                Ok(false)
            }
        }
    }

    /// Scans up to the given number of stored nodes and removes those whose attestation fails
    /// re-verification (expired or referencing stale whitelists), except the nodes in use: each
    /// participant's current node and the node it is migrating to. Gives one attestation-storage
    /// grant back to the owner of each node removed and returns the number of nodes removed.
    /// Callable by anyone while the protocol is in [`Running`](ProtocolContractState::Running).
    #[handle_result]
    pub fn clean_invalid_attestations(&mut self, max_scan: u32) -> Result<u32, Error> {
        log!(
            "clean_invalid_attestations: signer={}, max_scan={}",
            env::signer_account_id(),
            max_scan
        );
        // Running-only: keygen / resharing may reference attestations that have not yet
        // been activated, so cleanup is off-limits during those phases.
        let ProtocolContractState::Running(running_state) = &self.protocol_state else {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        };
        let participants = running_state.participants();
        let is_in_use = |node: &Node| {
            let Some(participant) = participants.info(&node.owner) else {
                return false;
            };
            let is_current_node = node.tls_public_key == participant.tls_public_key;
            let is_migration_destination = self
                .node_migrations
                .ongoing_migration(&node.owner)
                .is_some_and(|migration| {
                    migration.destination_node_info.tls_public_key == node.tls_public_key
                });
            is_current_node || is_migration_destination
        };
        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);
        let removed_entry_owners = self.tee_state.clean_invalid_attestations(
            tee_upgrade_deadline_duration,
            usize::try_from(max_scan).expect("u32 should fit in a usize on wasm32 targets"),
            is_in_use,
        );
        for account_id in &removed_entry_owners {
            self.return_attestation_storage_grant(account_id);
        }
        Ok(u32::try_from(removed_entry_owners.len())
            .expect("u32 should always be convertible from usize on wasm32"))
    }

    /// Verify-quote callback: on a verifier verdict it runs the post-DCAP checks and stores the
    /// attestation, consuming one attestation-storage grant if the entry is new. On any failure
    /// it fails the submitter's transaction.
    #[private]
    pub fn resolve_verification(
        &mut self,
        #[serializer(borsh)] context: VerificationContext,
        #[serializer(borsh)]
        #[callback_result]
        result: Result<VerificationResultWithCollateralDates, PromiseError>,
    ) -> PromiseOrValue<()> {
        let account_id = context.node.account_id.clone();
        log!("resolve_verification: account_id={account_id}");

        let attestation_result = match result {
            Ok(VerificationResultWithCollateralDates::Verified {
                report,
                collateral_dates,
            }) => self.verify_post_dcap_and_store(context, &report, &collateral_dates),
            Ok(VerificationResultWithCollateralDates::Rejected(reason)) => {
                log!("verifier rejected quote for {account_id}: {reason}");
                Err(TeeError::QuoteRejected {
                    reason: reason.to_string(),
                }
                .into())
            }
            // No verdict (verifier unreachable, panicked, or out of gas)
            Err(promise_err) => {
                log!("verifier did not answer for {account_id}: {promise_err:?}");
                Err(TeeError::VerifierUnavailable.into())
            }
        };

        match attestation_result {
            Ok(()) => PromiseOrValue::Value(()),
            Err(err) => {
                // Fail the submitter's transaction from a separate receipt so any prior state
                // commits (a panic here would roll it back)
                let promise = Self::ext_self()
                    .with_static_gas(Gas::from_tgas(
                        self.config.fail_attestation_submission_tera_gas,
                    ))
                    .fail_attestation_submission(err.to_string());
                PromiseOrValue::Promise(promise.as_return())
            }
        }
    }

    /// Runs the post-DCAP checks and stores the attestation for a
    /// [`VerificationResultWithCollateralDates::Verified`] response. Re-checks the submission
    /// before storing, since this runs a receipt later than the submission: meanwhile another
    /// account may have claimed the TLS key, or the grant may have been spent.
    fn verify_post_dcap_and_store(
        &mut self,
        VerificationContext { node, tcb_info }: VerificationContext,
        report: &VerifiedReport,
        collateral_dates: &CollateralDates,
    ) -> Result<(), Error> {
        let account_id = node.account_id.clone();
        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);

        self.assert_attestation_submission_allowed(&account_id, &node.tls_public_key)?;

        let is_new_node = self
            .tee_state
            .verify_and_store_dstack(
                node,
                &tcb_info,
                report,
                collateral_dates,
                tee_upgrade_deadline_duration,
            )
            .inspect_err(|err| log!("post-DCAP check failed for {account_id}: {err}"))?;
        if is_new_node {
            self.consume_attestation_storage_grant(&account_id);
        }
        self.resume_if_all_participants_attested();

        Ok(())
    }

    #[private]
    pub fn fail_attestation_submission(reason: String) {
        log!("fail_attestation_submission: {reason}");
        env::panic_str(&reason);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::config::Config;
    use crate::dto_mapping::IntoContractType;
    use crate::primitives;
    use crate::primitives::participants::{ParticipantInfo, Participants};
    use crate::primitives::thresholds::{GovernanceThreshold, GovernanceThresholdParameters};
    use crate::tee;
    use crate::tee::proposal::{self, NodeImageHash};
    use crate::tee::tee_state::{AttestationSubmissionError, Node, TeeState};
    use crate::tee::test_utils::NANOS_PER_SECOND;
    use dtos::{
        Attestation, Curve, DomainConfig, DomainId, Ed25519PublicKey, MockAttestation, Protocol,
        ReconstructionThreshold,
    };
    use mpc_attestation::attestation::{
        MOCK_EXPIRATION_DURATION_SECONDS, MockAttestation as MpcMockAttestation,
        ValidatedDstackAttestation, VerifiedAttestation,
    };
    use mpc_primitives::hash::LauncherImageHash;
    use near_mpc_contract_interface::types::DomainPurpose;
    use near_sdk::test_utils::VMContextBuilder;
    use near_sdk::testing_env;
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::assert_matches;
    use test_utils::attestation::{self, VALID_ATTESTATION_TIMESTAMP};

    #[test]
    #[should_panic(expected = "Caller must be the signer account")]
    fn test_submit_participant_info_panics_if_predecessor_differs() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut contract =
            api::test_utils::running_contract_called_by_participant_via_forwarder(&mut rng);

        // When, Then
        let _ = contract.submit_participant_info(
            Attestation::Mock(MockAttestation::Valid),
            primitives::test_utils::bogus_ed25519_public_key(&mut rng),
        );
    }

    fn verified_verdict() -> VerificationResultWithCollateralDates {
        VerificationResultWithCollateralDates::Verified {
            report: attestation::verified_report(),
            collateral_dates: attestation::collateral_dates(),
        }
    }

    fn must_store_expired_node(contract: &mut MpcContract, node: dtos::NodeInfo) {
        tee::test_utils::set_block_secs(0);
        contract
            .tee_state
            .verify_and_store_mock(node, MpcMockAttestation::Valid, Duration::MAX)
            .unwrap();
        tee::test_utils::set_block_secs(MOCK_EXPIRATION_DURATION_SECONDS + 1);
    }

    fn participant_setup(
        rng: &mut impl rand_core::CryptoRng,
    ) -> (MpcContract, AccountId, Ed25519PublicKey) {
        let (_, contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, rng);
        let (participant, _, participant_info) =
            contract.protocol_state.active_participants().participants()[0].clone();
        (contract, participant, participant_info.tls_public_key)
    }

    #[test]
    fn submit_participant_info__should_accept_an_expired_participant_node_only_from_its_owner() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participant, tls_public_key) = participant_setup(&mut rng);
        must_store_expired_node(
            &mut contract,
            primitives::test_utils::create_node(&participant, &tls_public_key, &mut rng),
        );
        contract.clean_invalid_attestations(u32::MAX).unwrap();

        // When
        let outsider_result = api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &primitives::test_utils::gen_account_id(&mut rng),
            tls_public_key.clone(),
            &mut rng,
        );
        let owner_result = api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &participant,
            tls_public_key,
            &mut rng,
        );

        // Then
        assert_matches!(
            outsider_result,
            Err(Error::AttestationSubmission(
                AttestationSubmissionError::TlsKeyOwnedByOtherAccount
            ))
        );
        assert_matches!(owner_result, Ok(()));
    }

    enum ExpiringNode {
        CurrentNode,
        MigrationDestination,
        LeftoverNode,
        OrphanMigrationDestination,
        OtherAccountsNodeUnderParticipantTlsKey,
    }

    #[rstest]
    #[case::current_node(ExpiringNode::CurrentNode, true)]
    #[case::migration_destination(ExpiringNode::MigrationDestination, true)]
    #[case::leftover_node(ExpiringNode::LeftoverNode, false)]
    #[case::orphan_migration_destination(ExpiringNode::OrphanMigrationDestination, false)]
    #[case::other_accounts_node_under_participant_tls_key(
        ExpiringNode::OtherAccountsNodeUnderParticipantTlsKey,
        false
    )]
    fn clean_invalid_attestations__should_keep_an_expired_node_only_while_a_participant_uses_it(
        #[case] expiring_node: ExpiringNode,
        #[case] is_kept: bool,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participant, tls_public_key) = participant_setup(&mut rng);
        let (node, migrating_account) = match expiring_node {
            ExpiringNode::CurrentNode => (
                primitives::test_utils::create_node(&participant, &tls_public_key, &mut rng),
                None,
            ),
            ExpiringNode::MigrationDestination => (
                primitives::test_utils::node_for(&participant, &mut rng),
                Some(participant),
            ),
            ExpiringNode::LeftoverNode => (
                primitives::test_utils::node_for(&participant, &mut rng),
                None,
            ),
            ExpiringNode::OrphanMigrationDestination => {
                let non_participant = primitives::test_utils::gen_account_id(&mut rng);
                (
                    primitives::test_utils::node_for(&non_participant, &mut rng),
                    Some(non_participant),
                )
            }
            ExpiringNode::OtherAccountsNodeUnderParticipantTlsKey => {
                contract.tee_state.nodes.remove(&tls_public_key);
                (
                    primitives::test_utils::create_node(
                        &primitives::test_utils::gen_account_id(&mut rng),
                        &tls_public_key,
                        &mut rng,
                    ),
                    None,
                )
            }
        };
        if let Some(account_id) = migrating_account {
            contract
                .node_migrations
                .set_destination_node_info(account_id, api::test_utils::destination_of(&node));
        }
        must_store_expired_node(&mut contract, node.clone());

        // When
        contract.clean_invalid_attestations(u32::MAX).unwrap();

        // Then
        assert_eq!(contract.get_tee_accounts().contains(&node), is_kept);
    }

    #[rstest]
    fn clean_invalid_attestations__should_reject_when_not_running(
        #[values(api::test_utils::initializing_state, api::test_utils::resharing_state)]
        gen_protocol_state: fn(&mut StdRng) -> ProtocolContractState,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let protocol_state = gen_protocol_state(&mut rng);
        let mut contract = MpcContract::new_from_protocol_state(protocol_state);

        // When
        let result = contract.clean_invalid_attestations(u32::MAX);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidState(InvalidState::ProtocolStateNotRunning))
        );
    }

    fn dstack_verification_setup(
        rng: &mut impl rand::RngExt,
    ) -> (MpcContract, VerificationContext) {
        let mut contract =
            MpcContract::new_from_protocol_state(api::test_utils::running_state(rng));
        let context = prepare_dstack_verification(&mut contract);
        (contract, context)
    }

    /// Sets a block time at which the dstack fixture is valid, with the contract as caller, and
    /// readies `contract` to store the fixture's node.
    fn prepare_dstack_verification(contract: &mut MpcContract) -> VerificationContext {
        let contract_account_id = env::current_account_id();
        let context = VMContextBuilder::new()
            .current_account_id(contract_account_id.clone())
            .predecessor_account_id(contract_account_id)
            .block_timestamp(VALID_ATTESTATION_TIMESTAMP * 1_000_000_000)
            .build();
        testing_env!(context);

        tee::test_utils::whitelist_dstack_measurements(
            &mut contract.tee_state,
            attestation::image_digest(),
            attestation::launcher_image_hash(),
            attestation::measurements(),
            Some(attestation::launcher_compose_digest()),
        );

        let node = tee::test_utils::dstack_fixture_node();
        // Storing a new entry consumes a grant, so stand in for the operator's prepayment.
        contract
            .available_attestation_grants
            .insert(node.account_id.clone(), 1);
        VerificationContext {
            node,
            tcb_info: attestation::mock_tcb_info(),
        }
    }

    /// The deposit must be exactly `fee × grants`, which is what makes a remainder — and so a
    /// refund path — impossible.
    #[rstest]
    #[case::one_yocto_short(-1)]
    #[case::one_yocto_over(1)]
    fn prepay_attestation_storage__should_reject_a_deposit_that_is_not_an_exact_multiple(
        #[case] offset: i128,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_, mut contract, _) = api::test_utils::basic_setup(Curve::Edwards25519, &mut rng);
        let node: AccountId = "newcomer.near".parse().unwrap();
        let fee = u128::from(contract.config().attestation_storage_fee_millinear);
        let exact = NearToken::from_millinear(fee * 2).as_yoctonear();
        let attached = NearToken::from_yoctonear((exact as i128 + offset) as u128);
        testing_env!(
            VMContextBuilder::new()
                .predecessor_account_id("operator.near".parse().unwrap())
                .attached_deposit(attached)
                .build()
        );

        // When
        let result = contract.prepay_attestation_storage(node.clone(), 2);

        // Then
        assert_matches!(
            &result,
            Err(Error::InvalidParameters(InvalidParameters::UnexpectedDeposit {
                attached: a,
                required
            })) if *a == attached.as_yoctonear() && *required == exact
        );
        assert_eq!(contract.available_attestation_grants(node), 0);
    }

    #[test]
    fn prepay_attestation_storage__should_reject_zero_grants() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_, mut contract, _) = api::test_utils::basic_setup(Curve::Edwards25519, &mut rng);
        let node: AccountId = "newcomer.near".parse().unwrap();
        testing_env!(
            VMContextBuilder::new()
                .predecessor_account_id("operator.near".parse().unwrap())
                .attached_deposit(NearToken::ZERO)
                .build()
        );

        // When
        let result = contract.prepay_attestation_storage(node.clone(), 0);

        // Then
        assert_matches!(
            &result,
            Err(Error::InvalidParameters(
                InvalidParameters::MalformedPayload { .. }
            ))
        );
        assert_eq!(contract.available_attestation_grants(node), 0);
    }

    /// Without this the async path would store for free while the synchronous one charged.
    #[test]
    fn resolve_verification__should_consume_one_grant_when_the_entry_is_new() {
        // Given: the setup prepays one grant for alice.near.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, context) = dstack_verification_setup(&mut rng);
        let account_id = context.node.account_id.clone();
        assert_eq!(contract.available_attestation_grants(account_id.clone()), 1);

        // When
        let result = contract.resolve_verification(context, Ok(verified_verdict()));

        // Then
        // assert_matches! requires Debug, which PromiseOrValue doesn't implement
        assert!(matches!(result, PromiseOrValue::Value(())));
        assert_eq!(
            contract.available_attestation_grants(account_id),
            0,
            "storing a new entry should consume the grant"
        );
    }

    /// The callback runs a receipt later than the submission that reserved the grant, so it
    /// re-checks availability: another submission from the same account may have spent it in
    /// between. Without the re-check this would store an entry no grant paid for.
    #[test]
    fn resolve_verification__should_store_nothing_when_the_grant_was_spent_before_the_callback() {
        // Given: the grant reserved at submit time is gone by the time the callback runs.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, context) = dstack_verification_setup(&mut rng);
        let account_id = context.node.account_id.clone();
        contract.available_attestation_grants.remove(&account_id);

        // When
        let result = contract.resolve_verification(context, Ok(verified_verdict()));

        // Then: the submitter's transaction is failed from its own receipt, and nothing is stored.
        // assert_matches! requires Debug, which PromiseOrValue doesn't implement
        assert!(matches!(result, PromiseOrValue::Promise(_)));
        assert!(contract.tee_state.nodes.is_empty());
    }

    #[test]
    fn resolve_verification__should_store_on_verified_verdict() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, context) = dstack_verification_setup(&mut rng);
        let node = context.node.clone();

        // When
        let result = contract.resolve_verification(context, Ok(verified_verdict()));

        // Then
        // assert_matches! requires Debug, which PromiseOrValue doesn't implement
        assert!(matches!(result, PromiseOrValue::Value(())));
        assert_eq!(contract.get_tee_accounts(), vec![node]);
    }

    #[test]
    fn resolve_verification__should_return_fail_promise_and_store_nothing_on_verifier_unavailable()
    {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, context) = dstack_verification_setup(&mut rng);

        // When
        let result = contract.resolve_verification(context, Err(PromiseError::Failed));

        // Then
        // assert_matches! requires Debug, which PromiseOrValue doesn't implement
        assert!(matches!(result, PromiseOrValue::Promise(_)));
        assert!(contract.tee_state.nodes.is_empty());
    }

    #[test]
    fn resolve_verification__should_resume_requests_when_the_last_participant_attests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let fixture_node = tee::test_utils::dstack_fixture_node();
        let attested_participants = primitives::test_utils::gen_participants(2, &mut rng);
        let mut participants = attested_participants.clone();
        participants
            .insert(
                fixture_node.account_id,
                ParticipantInfo {
                    url: primitives::test_utils::gen_participant_url(2),
                    tls_public_key: fixture_node.tls_public_key,
                },
            )
            .unwrap();
        let mut contract = freshly_initialized_contract(&participants, 2);
        contract.tee_state =
            TeeState::with_mocked_participant_attestations(&attested_participants, &mut rng);
        let context = prepare_dstack_verification(&mut contract);

        // When
        let result = contract.resolve_verification(context, Ok(verified_verdict()));

        // Then
        // assert_matches! requires Debug, which PromiseOrValue doesn't implement
        assert!(matches!(result, PromiseOrValue::Value(())));
        assert!(contract.accept_requests);
    }

    /// A contract fresh from [`MpcContract::init`]: no participant has attested yet.
    fn freshly_initialized_contract(
        participants: &Participants,
        governance_threshold: u64,
    ) -> MpcContract {
        let parameters = GovernanceThresholdParameters::new(
            participants.clone(),
            GovernanceThreshold::new(governance_threshold),
        )
        .unwrap();
        MpcContract::init(
            (&parameters).into_dto_type(),
            primitives::test_utils::bogus_tee_verifier_account_id(),
            primitives::test_utils::bogus_genesis_hash(),
            None,
        )
        .unwrap()
    }

    #[rstest]
    #[case::last_participant_attests(3, true)]
    #[case::one_participant_unattested(2, false)]
    fn submit_participant_info__should_resume_requests_only_once_every_participant_attested(
        #[case] num_attesting: usize,
        #[case] expected_accept_requests: bool,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let participants = primitives::test_utils::gen_participants(3, &mut rng);
        let mut contract = freshly_initialized_contract(&participants, 2);

        // When
        for (account_id, _, info) in participants.participants().iter().take(num_attesting) {
            api::test_utils::prepay_and_submit_mock_attestation(
                &mut contract,
                account_id,
                info.tls_public_key.clone(),
                &mut rng,
            )
            .unwrap();
        }

        // Then
        assert_eq!(contract.accept_requests, expected_accept_requests);
    }

    #[test]
    fn submit_participant_info__should_reject_an_unattested_participants_tls_key_from_another_account()
     {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let participants = primitives::test_utils::gen_participants(3, &mut rng);
        let mut contract = freshly_initialized_contract(&participants, 2);
        let (_, _, participant_info) = &participants.participants()[0];

        // When
        let result = api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &primitives::test_utils::gen_account_id(&mut rng),
            participant_info.tls_public_key.clone(),
            &mut rng,
        );

        // Then
        assert_matches!(
            result,
            Err(Error::AttestationSubmission(
                AttestationSubmissionError::TlsKeyOwnedByOtherAccount
            ))
        );
    }

    #[test]
    fn verify_tee__should_resume_requests_once_every_participant_attested() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let participants = primitives::test_utils::gen_participants(3, &mut rng);
        let mut contract = freshly_initialized_contract(&participants, 2);
        contract.tee_state =
            TeeState::with_mocked_participant_attestations(&participants, &mut rng);
        let (first_account_id, _, _) = &participants.participants()[0];
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(first_account_id.clone())
                .predecessor_account_id(first_account_id.clone())
                .build()
        );

        // When
        let result = contract.verify_tee();

        // Then
        assert_matches!(result, Ok(true));
        assert!(contract.accept_requests);
    }

    #[test]
    #[should_panic(expected = "Caller must be an attested participant")]
    fn test_attested_but_not_participant_panics() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, _) = participant_setup(&mut rng);
        let outsider = primitives::test_utils::gen_account_id(&mut rng);
        api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &outsider,
            primitives::test_utils::bogus_ed25519_public_key(&mut rng),
            &mut rng,
        )
        .unwrap();

        // When, Then
        contract.assert_caller_is_attested_participant_and_protocol_active();
    }

    #[rstest]
    #[case::node_under_another_tls_key(|node, rng: &mut StdRng| dtos::NodeInfo { tls_public_key: primitives::test_utils::bogus_ed25519_public_key(rng), ..node })]
    #[case::node_of_another_account(|node, rng: &mut StdRng| dtos::NodeInfo { account_id: primitives::test_utils::gen_account_id(rng), ..node })]
    #[case::node_with_another_signer_key(|node, rng: &mut StdRng| dtos::NodeInfo { account_public_key: primitives::test_utils::bogus_ed25519_public_key(rng), ..node })]
    #[should_panic(expected = "Caller must be an attested participant")]
    fn assert_caller_is_attested_participant_and_protocol_active__should_reject_a_participant_not_signing_as_its_node(
        #[case] stored_node: fn(dtos::NodeInfo, &mut StdRng) -> dtos::NodeInfo,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, account_id, tls_public_key) = participant_setup(&mut rng);
        let signers_node =
            primitives::test_utils::create_node(&account_id, &tls_public_key, &mut rng);
        contract.tee_state.nodes.remove(&tls_public_key);
        contract
            .tee_state
            .verify_and_store_mock(
                stored_node(signers_node.clone(), &mut rng),
                MpcMockAttestation::Valid,
                Duration::MAX,
            )
            .unwrap();
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(account_id.clone())
                .predecessor_account_id(account_id)
                .signer_account_pk(signers_node.account_public_key.into())
                .build()
        );

        // When, Then
        contract.assert_caller_is_attested_participant_and_protocol_active();
    }

    #[rstest]
    fn verify_tee__should_set_the_pause_flag_without_kicking_out_when_an_attestation_expired(
        #[values(false, true)] enforce_attested_connections: bool,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut contract = running_contract_with_expired_last_attestation(&mut rng);
        contract.config.enforce_attested_connections = enforce_attested_connections;
        let state_before = contract.state();

        // When
        let result = contract.verify_tee();

        // Then
        assert_matches!(result, Ok(false));
        assert_eq!(contract.state(), state_before);
        assert!(!contract.accept_requests);
    }

    #[test]
    fn submit_participant_info__should_resume_requests_once_the_expired_participant_attests_again()
    {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut contract = running_contract_with_expired_last_attestation(&mut rng);
        assert_matches!(contract.verify_tee(), Ok(false));
        let (account_id, _, participant_info) =
            contract.protocol_state.active_participants().participants()[2].clone();

        // When
        api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &account_id,
            participant_info.tls_public_key,
            &mut rng,
        )
        .unwrap();

        // Then
        assert!(contract.accept_requests);
    }

    /// A Running contract with three participants, where the last participant's attestation has
    /// expired at the block time of a `verify_tee` call by the first participant.
    fn running_contract_with_expired_last_attestation(rng: &mut impl rand::RngExt) -> MpcContract {
        const ATTESTATION_EXPIRY_SECONDS: u64 = 5;
        const TEE_UPGRADE_DURATION: Duration = Duration::MAX;

        let participants = primitives::test_utils::gen_participants(3, rng);
        let parameters =
            GovernanceThresholdParameters::new(participants.clone(), GovernanceThreshold::new(2))
                .unwrap();
        let domain = DomainConfig {
            id: DomainId::default(),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        };
        let mut contract = api::test_utils::init_running_with_domain(&parameters, domain);
        api::test_utils::prepay_and_attest_all_participants(&mut contract, rng);

        let participant_list: Vec<_> = participants.participants().to_vec();
        let (target_account_id, _, target_participant_info) = &participant_list[2];
        let node = primitives::test_utils::create_node(
            target_account_id,
            &target_participant_info.tls_public_key,
            rng,
        );
        contract
            .tee_state
            .verify_and_store_mock(
                node,
                attestation::mock_expiring_at(ATTESTATION_EXPIRY_SECONDS).into_contract_type(),
                TEE_UPGRADE_DURATION,
            )
            .expect("mock attestation is not yet expired and valid");

        let (first_account_id, _, _) = &participant_list[0];
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(first_account_id.clone())
                .predecessor_account_id(first_account_id.clone())
                .block_timestamp((ATTESTATION_EXPIRY_SECONDS + 1) * 1_000_000_000) // nanoseconds
                .build()
        );
        contract
    }

    #[test]
    fn verify_tee__should_keep_used_launcher_and_drop_unused_one() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        const LAUNCHER_TTL_SECONDS: u64 = 100;
        const ADOPTED_ADDED_AT_SECS: u64 = 1;
        const NEVER_ADOPTED_ADDED_AT_SECS: u64 = ADOPTED_ADDED_AT_SECS + 1;
        let (mut contract, account_id, tls_public_key) = participant_setup(&mut rng);
        contract.config.launcher_hash_unused_ttl_seconds = LAUNCHER_TTL_SECONDS;
        let ttl = Duration::from_secs(LAUNCHER_TTL_SECONDS);
        let mpc_hash = NodeImageHash::from([10u8; 32]);
        let adopted = LauncherImageHash::from([1u8; 32]);
        let never_adopted = LauncherImageHash::from([2u8; 32]);

        tee::test_utils::set_block_secs(ADOPTED_ADDED_AT_SECS);
        tee::test_utils::allow_launcher(&mut contract.tee_state, adopted, mpc_hash, ttl);
        contract
            .tee_state
            .verify_and_store_mock(
                primitives::test_utils::create_node(&account_id, &tls_public_key, &mut rng),
                MpcMockAttestation::WithConstraints {
                    mpc_docker_image_hash: None,
                    launcher_docker_compose_hash: Some(proposal::get_docker_compose_hash(
                        &adopted, &mpc_hash, None,
                    )),
                    expiry_timestamp_seconds: None,
                    expected_measurements: None,
                },
                Duration::MAX,
            )
            .unwrap();
        tee::test_utils::set_block_secs(NEVER_ADOPTED_ADDED_AT_SECS);
        tee::test_utils::allow_launcher(&mut contract.tee_state, never_adopted, mpc_hash, ttl);

        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(account_id.clone())
                .predecessor_account_id(account_id)
                .block_timestamp(
                    (NEVER_ADOPTED_ADDED_AT_SECS + LAUNCHER_TTL_SECONDS + 1) * NANOS_PER_SECOND,
                )
                .build()
        );

        // When
        let result = contract.verify_tee();

        // Then
        assert_matches!(result, Ok(true));
        assert_matches!(contract.protocol_state, ProtocolContractState::Running(_));
        assert_eq!(
            contract.tee_state.get_allowed_launcher_hashes(),
            vec![adopted]
        );
    }

    const MAX_HASH: [u8; 32] = [0xff; 32];

    /// Charged storage of the largest attestation entry the contract can store, in bytes:
    /// a 64-byte account id (NEAR's cap) plus fixed-width keys and the largest
    /// [`VerifiedAttestation`] variant, including the
    /// [`IterableMap`](near_sdk::store::IterableMap) record overhead.
    const WORST_CASE_ENTRY_BYTES: u64 = 612;

    /// Ceiling on one entry's storage cost at today's price, with headroom over
    /// [`WORST_CASE_ENTRY_BYTES`] for storage-price changes.
    const WORST_CASE_ENTRY_COST_CEILING: NearToken = NearToken::from_millinear(10);

    fn worst_case_dstack_attestation() -> VerifiedAttestation {
        VerifiedAttestation::Dstack(ValidatedDstackAttestation {
            mpc_image_hash: MAX_HASH.into(),
            launcher_compose_hash: MAX_HASH.into(),
            expiry_timestamp_seconds: u64::MAX,
            measurements: mpc_attestation::attestation::default_measurements(),
        })
    }

    fn worst_case_mock_attestation() -> VerifiedAttestation {
        VerifiedAttestation::Mock(MpcMockAttestation::WithConstraints {
            mpc_docker_image_hash: Some(MAX_HASH.into()),
            launcher_docker_compose_hash: Some(MAX_HASH.into()),
            expiry_timestamp_seconds: Some(u64::MAX),
            expected_measurements: Some(mpc_attestation::attestation::default_measurements()),
        })
    }

    /// Storage the contract pays for one stored attestation entry, measured the way the runtime
    /// charges it. NEAR caps an account id at 64 bytes; both of a node's keys are fixed-size,
    /// so this is the worst case for the given attestation variant.
    fn measure_stored_entry_bytes(
        verified_attestation: VerifiedAttestation,
        rng: &mut impl rand::RngExt,
    ) -> u64 {
        testing_env!(VMContextBuilder::new().build());
        let tls_public_key = primitives::test_utils::bogus_ed25519_public_key(rng);

        let mut tee_state = TeeState::default();
        let before = env::storage_usage();
        tee_state.nodes.insert(
            tls_public_key.clone(),
            Node {
                owner: "a".repeat(64).parse().unwrap(),
                tls_public_key,
                signer_public_key: primitives::test_utils::bogus_ed25519_public_key(rng),
                attestation: verified_attestation,
                attestation_accepted_at_seconds: u64::MAX,
            },
        );
        tee_state.nodes.flush();

        env::storage_usage() - before
    }

    fn measure_grant_row_bytes() -> u64 {
        let mut rng = rand::rngs::StdRng::from_seed([42u8; 32]);
        let (_, mut contract, _) = api::test_utils::basic_setup(Curve::Edwards25519, &mut rng);
        testing_env!(VMContextBuilder::new().build());
        let account: AccountId = "a".repeat(64).parse().unwrap();

        let before = env::storage_usage();
        contract.available_attestation_grants.insert(account, 1);
        contract.available_attestation_grants.flush();

        env::storage_usage() - before
    }

    /// Pins the exact stored size of the largest variant of each attestation kind.
    ///
    /// Do not update these numbers just to make a failing case pass. The contract funds every
    /// entry from its own balance, so a size change alters what the contract pays per node, and
    /// everything derived from it must be revisited in the same change — today
    /// [`WORST_CASE_ENTRY_BYTES`] and [`WORST_CASE_ENTRY_COST_CEILING`].
    ///
    /// The prepaid-storage fee is sized from these numbers.
    #[rstest]
    #[case::dstack(607, worst_case_dstack_attestation())]
    #[case::mock(612, worst_case_mock_attestation())]
    fn stored_attestation_entry__should_have_the_pinned_size(
        #[case] expected_bytes: u64,
        #[case] verified_attestation: VerifiedAttestation,
    ) {
        // Given / When
        let mut rng = StdRng::seed_from_u64(42);
        let bytes_stored = measure_stored_entry_bytes(verified_attestation, &mut rng);

        // Then
        assert_eq!(
            bytes_stored, expected_bytes,
            "stored entry size changed; see this test's doc comment before updating the number"
        );
        assert!(
            bytes_stored <= WORST_CASE_ENTRY_BYTES,
            "entry ({bytes_stored} bytes) exceeds the pinned worst case \
             ({WORST_CASE_ENTRY_BYTES} bytes)"
        );
    }

    /// The fee covers the worst-case entry plus the grants row, and is held to twice that, so
    /// growth is caught while there is still room rather than once the fee is already breached.
    /// A failure here is a prompt to re-price, not a broken test.
    ///
    /// Does not guard a real storage re-pricing: [`env::storage_byte_cost`] is a near-sdk
    /// constant, not a protocol read.
    ///
    /// TODO(#4123): a fee voted below the floor is not caught here either.
    #[test]
    fn attestation_storage_fee__should_keep_double_the_floor() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        const BUFFER: u128 = 2;
        let worst_case_entry_bytes =
            measure_stored_entry_bytes(worst_case_mock_attestation(), &mut rng).max(
                measure_stored_entry_bytes(worst_case_dstack_attestation(), &mut rng),
            );
        let floor_bytes = worst_case_entry_bytes + measure_grant_row_bytes();

        // When
        let floor = env::storage_byte_cost().saturating_mul(u128::from(floor_bytes));
        let fee = NearToken::from_millinear(u128::from(
            Config::default().attestation_storage_fee_millinear,
        ));

        // Then
        assert!(
            floor.saturating_mul(BUFFER) <= fee,
            "attestation storage fee ({fee}) must be at least {BUFFER}x the floor \
             ({floor_bytes} bytes, {floor}) at today's storage price"
        );
    }

    #[rstest]
    #[case::dstack(worst_case_dstack_attestation())]
    #[case::mock(worst_case_mock_attestation())]
    fn stored_attestation_entry__should_stay_under_the_cost_ceiling(
        #[case] verified_attestation: VerifiedAttestation,
    ) {
        // Given / When
        let mut rng = StdRng::seed_from_u64(42);
        let bytes_grown = measure_stored_entry_bytes(verified_attestation, &mut rng);
        let cost = env::storage_byte_cost().saturating_mul(u128::from(bytes_grown));

        // Then
        assert!(
            cost <= WORST_CASE_ENTRY_COST_CEILING,
            "worst-case entry cost ({bytes_grown} bytes, {cost}) must stay under \
             {WORST_CASE_ENTRY_COST_CEILING} at today's storage price"
        );
    }
}
