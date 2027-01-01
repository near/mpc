//! Signer and voter authentication shared by the governance entrypoints.

use crate::MpcContract;
use crate::errors::{Error, InvalidParameters};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_sdk::{AccountId, env};
use std::time::Duration;

impl MpcContract {
    /// Get our own account id as a voter. Returns an error if we are not a participant.
    fn voter_account(&self) -> Result<AccountId, Error> {
        if !Self::caller_is_signer() {
            return Err(InvalidParameters::CallerNotSigner.into());
        }
        let voter = env::signer_account_id();
        self.protocol_state.authenticate_update_vote()?;
        Ok(voter)
    }

    /// Returns true if the caller is the signer account.
    fn caller_is_signer() -> bool {
        let signer = env::signer_account_id();
        let predecessor = env::predecessor_account_id();
        signer == predecessor
    }

    /// Get our own account id as a voter. If we are not a participant, panic.
    /// also ensures that the caller is the signer account.
    pub(crate) fn voter_or_panic(&self) -> AccountId {
        Self::assert_caller_is_signer();
        match self.voter_account() {
            Ok(voter) => voter,
            Err(err) => env::panic_str(&format!("not a voter, {:?}", err)),
        }
    }

    /// Ensures that the caller is an attested participant
    /// in the currently active protocol phase.
    ///
    /// Under [`crate::config::Config::enforce_attested_connections`], the caller's attestation must
    /// still pass. Otherwise it is not re-verified here: [`Self::verify_tee`] stops accepting
    /// requests while any participant's attestation no longer passes.
    ///
    /// Active phases:
    /// - [`Initializing`](crate::state::ProtocolContractState::Initializing) → uses proposed participants from generating_key
    /// - [`Running`](crate::state::ProtocolContractState::Running) → uses current active participants
    /// - [`Resharing`](crate::state::ProtocolContractState::Resharing) → uses new participants from resharing proposal
    ///
    /// Panics if:
    /// - The protocol is not active (e.g., NotInitialized)
    /// - The caller is not attested or not in the relevant participants set
    /// - The caller is not the signer account
    pub(crate) fn assert_caller_is_attested_participant_and_protocol_active(&self) {
        let participants = self.protocol_state.active_participants();

        let signer_id = Self::assert_caller_is_signer();

        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);

        let is_attested = participants.info(&signer_id).is_some_and(|info| {
            self.tee_state
                .node_signed_by(&signer_id, &info.tls_public_key, &env::signer_account_pk())
                .is_some_and(|node| {
                    !self.config.enforce_attested_connections
                        || self
                            .tee_state
                            .has_valid_attestation(node, tee_upgrade_deadline_duration)
                })
        });

        assert!(is_attested, "Caller must be an attested participant");
    }

    /// Ensures the current call originates from the signer account itself.
    /// Panics if `signer_account_id` and `predecessor_account_id` differ.
    ///
    /// This can be used to enforce the policy that **all governance methods must be called
    /// directly from the participant's own NEAR account**, never forwarded through another
    /// contract such as a multisig.
    pub(crate) fn assert_caller_is_signer() -> AccountId {
        let signer_id = env::signer_account_id();
        let predecessor_id = env::predecessor_account_id();

        assert_eq!(
            signer_id, predecessor_id,
            "Caller must be the signer account (signer: {}, predecessor: {})",
            signer_id, predecessor_id
        );

        signer_id
    }

    /// TLS key of the node that signed the current transaction, which must be one of the
    /// account's
    /// 1. active participant node, or
    /// 2. new node, while the account migrates to it.
    ///
    /// A node counts as the signer when its attestation was submitted under the transaction's
    /// signer key.
    pub(crate) fn signer_node_tls_key(
        &self,
        signer_account_id: &AccountId,
    ) -> Option<Ed25519PublicKey> {
        // Checked before the migration record: an account voted out between
        // `start_node_migration` and `conclude_node_migration` keeps its record.
        let participant_info = self
            .protocol_state
            .active_participants()
            .info(signer_account_id)?;
        let signer_pk = env::signer_account_pk();
        let is_signers_node = |tls_key: &Ed25519PublicKey| {
            self.tee_state
                .node_signed_by(signer_account_id, tls_key, &signer_pk)
                .is_some()
        };

        if is_signers_node(&participant_info.tls_public_key) {
            return Some(participant_info.tls_public_key.clone());
        }
        let migration = self.node_migrations.ongoing_migration(signer_account_id)?;
        let destination_tls_key = &migration.destination_node_info.tls_public_key;
        is_signers_node(destination_tls_key).then(|| destination_tls_key.clone())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{
        dto_mapping,
        errors::TeeError,
        primitives::{domain::DomainRegistry, test_utils},
        state::{self, ProtocolContractState},
        tee::{self, tee_state::TeeState},
    };
    use mpc_attestation::attestation::{MOCK_EXPIRATION_DURATION_SECONDS, MockAttestation};
    use near_mpc_contract_interface::types::{
        self as dtos, AttemptId, DomainConfig, DomainId, DomainPurpose, EpochId, KeyEventId,
        Protocol, ReconstructionThreshold,
    };
    use near_sdk::{NearToken, test_utils::VMContextBuilder, testing_env};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::panic::{self, AssertUnwindSafe};

    const SIGN: DomainId = DomainId(0);
    const CKD: DomainId = DomainId(1);
    const FOREIGN_TX: DomainId = DomainId(2);

    type Call = fn(&mut MpcContract) -> Result<(), Error>;

    #[derive(Debug, PartialEq)]
    enum Refusal {
        Paused,
        CallerNotAttested,
    }

    #[rstest]
    #[case::sign(sign, Some(Refusal::Paused), None)]
    #[case::request_app_private_key(request_app_private_key, Some(Refusal::Paused), None)]
    #[case::verify_foreign_transaction(verify_foreign_transaction, Some(Refusal::Paused), None)]
    #[case::respond(respond, Some(Refusal::Paused), Some(Refusal::CallerNotAttested))]
    #[case::respond_ckd(respond_ckd, Some(Refusal::Paused), Some(Refusal::CallerNotAttested))]
    #[case::respond_verify_foreign_tx(
        respond_verify_foreign_tx,
        Some(Refusal::Paused),
        Some(Refusal::CallerNotAttested)
    )]
    #[case::start_keygen_instance(
        |contract: &mut MpcContract| contract.start_keygen_instance(key_event_id()),
        None,
        Some(Refusal::CallerNotAttested)
    )]
    #[case::vote_pk(
        |contract: &mut MpcContract| contract.vote_pk(key_event_id(), dtos::Ed25519PublicKey([1; 32]).into(), None),
        None,
        Some(Refusal::CallerNotAttested)
    )]
    #[case::start_reshare_instance(
        |contract: &mut MpcContract| contract.start_reshare_instance(key_event_id()),
        None,
        Some(Refusal::CallerNotAttested)
    )]
    #[case::vote_reshared(
        |contract: &mut MpcContract| contract.vote_reshared(key_event_id(), None),
        None,
        Some(Refusal::CallerNotAttested)
    )]
    #[case::vote_abort_key_event_instance(
        |contract: &mut MpcContract| contract.vote_abort_key_event_instance(key_event_id()),
        None,
        Some(Refusal::CallerNotAttested)
    )]
    fn enforcement__should_refuse_the_caller_instead_of_pausing(
        #[case] call: Call,
        #[case] refusal_while_paused: Option<Refusal>,
        #[case] refusal_under_enforcement: Option<Refusal>,
    ) {
        // Given
        let mut contract = paused_contract_called_by_a_node_with_an_expired_attestation();

        // When
        let while_paused = refusal(&mut contract, call);
        contract.config.enforce_attested_connections = true;
        let under_enforcement = refusal(&mut contract, call);

        // Then
        assert_eq!(
            (while_paused, under_enforcement),
            (refusal_while_paused, refusal_under_enforcement)
        );
    }

    fn paused_contract_called_by_a_node_with_an_expired_attestation() -> MpcContract {
        let mut rng = StdRng::seed_from_u64(42);
        let mut state = state::test_utils::gen_running_state(1, &mut rng);
        state.domains = DomainRegistry::from_raw_validated(
            [
                (SIGN, Protocol::CaitSith, DomainPurpose::Sign),
                (CKD, Protocol::ConfidentialKeyDerivation, DomainPurpose::CKD),
                (FOREIGN_TX, Protocol::CaitSith, DomainPurpose::ForeignTx),
            ]
            .map(|(id, protocol, purpose)| DomainConfig {
                id,
                protocol,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose,
            })
            .into(),
            DomainId(3),
        )
        .unwrap();
        let participants = state.parameters.participants().clone();
        let (account_id, _, info) = &participants.participants()[0];
        let node = test_utils::create_node(account_id, &info.tls_public_key, &mut rng);

        let mut contract =
            MpcContract::new_from_protocol_state(ProtocolContractState::Running(state));
        contract.accept_requests = false;
        contract.tee_state =
            TeeState::with_mocked_participant_attestations(&participants, &mut rng);
        tee::test_utils::set_block_secs(0);
        contract
            .tee_state
            .verify_and_store_mock(node.clone(), MockAttestation::Valid, Duration::MAX)
            .unwrap();
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(node.account_id.clone())
                .predecessor_account_id(node.account_id)
                .signer_account_pk(node.account_public_key.into())
                .attached_deposit(NearToken::from_near(1))
                .block_timestamp(
                    (MOCK_EXPIRATION_DURATION_SECONDS + 1) * tee::test_utils::NANOS_PER_SECOND
                )
                .build()
        );
        contract
    }

    /// Why the contract refuses the call, unless it gets as far as the checks of its arguments.
    fn refusal(contract: &mut MpcContract, call: Call) -> Option<Refusal> {
        let message = match panic::catch_unwind(AssertUnwindSafe(|| call(contract))) {
            Ok(result) => result.err()?.to_string(),
            Err(payload) => payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .expect("a panic should carry a message")
                .to_string(),
        };
        if message.contains(&TeeError::TeeValidationFailed.to_string()) {
            Some(Refusal::Paused)
        } else if message == "Caller must be an attested participant" {
            Some(Refusal::CallerNotAttested)
        } else {
            None
        }
    }

    fn sign(contract: &mut MpcContract) -> Result<(), Error> {
        contract.sign(dtos::SignRequestArgs {
            path: String::new(),
            payload: dtos::Payload::from_legacy_ecdsa([1; 32]),
            domain_id: SIGN,
        });
        Ok(())
    }

    fn respond(contract: &mut MpcContract) -> Result<(), Error> {
        contract.respond(
            dtos::SignatureRequest::new(
                SIGN,
                dtos::Payload::from_legacy_ecdsa([1; 32]),
                &env::signer_account_id(),
                "",
            ),
            signature(),
        )
    }

    fn request_app_private_key(contract: &mut MpcContract) -> Result<(), Error> {
        contract.request_app_private_key(dtos::CKDRequestArgs {
            derivation_path: String::new(),
            app_public_key: app_public_key(),
            domain_id: CKD,
        });
        Ok(())
    }

    fn respond_ckd(contract: &mut MpcContract) -> Result<(), Error> {
        contract.respond_ckd(
            dtos::CKDRequest::new(app_public_key(), CKD, &env::signer_account_id(), ""),
            dtos::CKDResponse {
                big_y: dtos::Bls12381G1PublicKey([1; 48]),
                big_c: dtos::Bls12381G1PublicKey([1; 48]),
            },
        )
    }

    fn verify_foreign_transaction(contract: &mut MpcContract) -> Result<(), Error> {
        contract.verify_foreign_transaction(foreign_tx_args());
        Ok(())
    }

    fn respond_verify_foreign_tx(contract: &mut MpcContract) -> Result<(), Error> {
        contract.respond_verify_foreign_tx(
            dto_mapping::args_into_verify_foreign_tx_request(foreign_tx_args()),
            dtos::VerifyForeignTransactionResponse {
                payload_hash: dtos::Hash256([1; 32]),
                signature: signature(),
            },
        )
    }

    fn key_event_id() -> KeyEventId {
        KeyEventId::new(EpochId::new(0), SIGN, AttemptId::new())
    }

    fn signature() -> dtos::SignatureResponse {
        dtos::SignatureResponse::Ed25519 {
            signature: [1; 64].into(),
        }
    }

    fn app_public_key() -> dtos::CKDAppPublicKey {
        dtos::CKDAppPublicKey::AppPublicKey(dtos::Bls12381G1PublicKey([1; 48]))
    }

    fn foreign_tx_args() -> dtos::VerifyForeignTransactionRequestArgs {
        dtos::VerifyForeignTransactionRequestArgs {
            domain_id: FOREIGN_TX,
            payload_version: dtos::ForeignTxPayloadVersion::V1,
            expected_payload_hash: None,
            request: dtos::ForeignChainRpcRequest::Bitcoin(dtos::BitcoinRpcRequest {
                tx_id: [1; 32].into(),
                confirmations: 1.into(),
                extractors: [dtos::BitcoinExtractor::BlockHash].into(),
            }),
        }
    }
}
