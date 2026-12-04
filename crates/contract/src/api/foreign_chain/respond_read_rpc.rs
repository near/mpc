use crate::errors::{Error, InvalidParameters, InvalidState, TeeError};
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::types::{self as dtos, YieldId};
use near_sdk::{env, log, near};

#[near]
impl MpcContract {
    /// Answers the [`read_rpc`](Self::read_rpc) request stored under `yield_id` with `outcome`.
    /// Only attested participants may call it.
    ///
    /// `signature` must sign the [`dtos::ForeignTxSignPayload::V2`] built from the stored
    /// request, `yield_id` and `outcome`, under the root public key of the request's domain.
    /// Resumes the yield with a [`dtos::ReadRpcResponse`] and removes the request. A second
    /// response for the same yield fails.
    #[handle_result]
    pub fn respond_read_rpc(
        &mut self,
        yield_id: YieldId,
        outcome: dtos::ReadRpcOutcome,
        signature: dtos::SignatureResponse,
    ) -> Result<(), Error> {
        let signer = Self::assert_caller_is_signer();
        log!(
            "respond_read_rpc: signer={}, yield_id={}",
            &signer,
            hex::encode(yield_id.0)
        );

        self.assert_caller_is_attested_participant_and_protocol_active();

        if !self.protocol_state.is_running_or_resharing() {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        }

        if !self.accept_requests {
            return Err(TeeError::TeeValidationFailed.into());
        }

        let pending = self
            .pending_read_rpc_requests
            .get(&yield_id)
            .ok_or(InvalidParameters::RequestNotFound)?;
        let payload_hash = pending
            .payload_to_sign(yield_id, outcome)
            .compute_msg_hash_with(|bytes| env::sha256_array(bytes))
            .map_err(|err| InvalidParameters::MalformedPayload {
                reason: err.to_string(),
            })?;
        self.verify_foreign_tx_signature(pending.domain_id, &payload_hash, &signature)?;

        let response = dtos::ReadRpcResponse {
            payload_hash,
            signature,
            request_block_height: pending.request_block_height,
            yield_id,
            outcome,
        };
        // False once the yield timed out, though its timeout callback may not have run yet. The
        // entry then stays for that callback to remove.
        if !env::promise_yield_resume_with_yield_id(
            &yield_id.0,
            serde_json::to_vec(&response).unwrap(),
        ) {
            return Err(InvalidParameters::RequestNotFound.into());
        }
        self.pending_read_rpc_requests.remove(&yield_id);
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api::foreign_chain;
    use crate::api::foreign_chain::test_utils::TwoDomainSetup;
    use crate::api::test_utils::{self, SharedSecretKey};
    use crate::errors::RespondError;
    use crate::primitives::thresholds::ProposedGovernanceThresholdParameters;
    use crate::state::ProtocolContractState;
    use dtos::{
        BlockHeight, DomainId, DomainPurpose, ForeignChain, ForeignTxSignPayload,
        ForeignTxSignPayloadV1, ForeignTxSignPayloadV2, Hash256, Protocol, ReadRpcOutcome,
    };
    use near_sdk::test_utils::VMContextBuilder;
    use near_sdk::{AccountId, NearToken, PromiseError, testing_env};
    use rand::SeedableRng;
    use rstest::rstest;
    use std::assert_matches;
    use std::collections::BTreeMap;
    use std::str::FromStr;

    const VERIFIED: ReadRpcOutcome = ReadRpcOutcome::Verified {};
    const NEGATIVE: ReadRpcOutcome = ReadRpcOutcome::Negative {};
    const INCONCLUSIVE: ReadRpcOutcome = ReadRpcOutcome::Inconclusive {};

    struct RespondSetup {
        contract: MpcContract,
        secret_key: k256::Scalar,
    }

    /// The mocked blockchain keeps the yields that [`MpcContract::read_rpc`] creates until the
    /// next `testing_env!`.
    fn setup_with_an_attested_participant_calling() -> RespondSetup {
        let mut rng = rand::rngs::StdRng::from_seed([42u8; 32]);
        let (_context, mut contract, secret_key) = test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            DomainPurpose::ForeignTx,
            &mut rng,
        );
        let SharedSecretKey::Secp256k1(secret_key) = secret_key else {
            unreachable!("a CaitSith domain has a secp256k1 key");
        };
        foreign_chain::test_utils::make_chains_available(
            &mut contract,
            [ForeignChain::Ethereum],
            &mut rng,
        );
        test_utils::with_active_participant_and_attested_context(&contract);
        RespondSetup {
            contract,
            secret_key,
        }
    }

    fn submit_requests_to<const N: usize>(
        contract: &mut MpcContract,
        domain_id: DomainId,
    ) -> [YieldId; N] {
        let public_key = contract.public_key(Some(domain_id)).unwrap();
        for _ in 0..N {
            contract.read_rpc(foreign_chain::test_utils::ethereum_request(
                public_key.clone(),
            ));
        }
        foreign_chain::test_utils::announced_yield_ids()
            .try_into()
            .unwrap()
    }

    fn submit_requests<const N: usize>(contract: &mut MpcContract) -> [YieldId; N] {
        submit_requests_to(contract, DomainId::default())
    }

    fn payload_for(yield_id: YieldId, outcome: ReadRpcOutcome) -> ForeignTxSignPayloadV2 {
        let request =
            foreign_chain::test_utils::ethereum_request(dtos::PublicKey::Ed25519([7u8; 32].into()));
        ForeignTxSignPayloadV2 {
            request: request.request,
            expected_values_hash: dtos::hash_expected_values(&request.expected_values).unwrap(),
            request_block_height: BlockHeight::from(env::block_height()),
            yield_id,
            outcome,
        }
    }

    fn sign(secret_key: &k256::Scalar, payload: ForeignTxSignPayloadV2) -> dtos::SignatureResponse {
        let payload_hash = ForeignTxSignPayload::V2(payload)
            .compute_msg_hash()
            .unwrap();
        foreign_chain::test_utils::sign_payload_hash(secret_key, &payload_hash)
    }

    fn is_pending(contract: &MpcContract, yield_id: &YieldId) -> bool {
        contract.pending_read_rpc_requests.get(yield_id).is_some()
    }

    fn answer(contract: &mut MpcContract, yield_id: YieldId, signature: dtos::SignatureResponse) {
        contract
            .respond_read_rpc(yield_id, VERIFIED, signature)
            .unwrap();
    }

    fn time_out(contract: &mut MpcContract, yield_id: YieldId, _: dtos::SignatureResponse) {
        contract
            .return_read_rpc_and_clean_state_on_timeout(yield_id, Err(PromiseError::Failed))
            .detach();
    }

    #[test]
    fn respond_read_rpc__should_resume_only_the_named_yield() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [answered, other] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(answered, VERIFIED));

        // When
        let result = contract.respond_read_rpc(answered, VERIFIED, signature);

        // Then
        assert_matches!(result, Ok(()));
        assert!(!is_pending(&contract, &answered));
        assert!(is_pending(&contract, &other));
    }

    #[rstest]
    #[case::verified(VERIFIED)]
    #[case::negative(NEGATIVE)]
    #[case::inconclusive(INCONCLUSIVE)]
    fn respond_read_rpc__should_accept_each_outcome(#[case] outcome: ReadRpcOutcome) {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, outcome));

        // When
        let result = contract.respond_read_rpc(yield_id, outcome, signature);

        // Then
        assert_matches!(result, Ok(()));
        assert!(!is_pending(&contract, &yield_id));
    }

    #[rstest]
    #[case::verified_as_negative(VERIFIED, NEGATIVE)]
    #[case::negative_as_inconclusive(NEGATIVE, INCONCLUSIVE)]
    #[case::inconclusive_as_verified(INCONCLUSIVE, VERIFIED)]
    fn respond_read_rpc__should_reject_a_signature_for_another_outcome(
        #[case] signed: ReadRpcOutcome,
        #[case] submitted: ReadRpcOutcome,
    ) {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, signed));

        // When
        let result = contract.respond_read_rpc(yield_id, submitted, signature);

        // Then
        assert_matches!(result, Err(Error::Respond(RespondError::InvalidSignature)));
        assert!(is_pending(&contract, &yield_id));
    }

    #[rstest]
    #[case::yield_id(|payload| ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
        yield_id: YieldId([9u8; 32]),
        ..payload
    }))]
    #[case::request_block_height(|payload| ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
        request_block_height: BlockHeight::from(env::block_height() + 1),
        ..payload
    }))]
    #[case::expected_values_hash(|payload| ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
        expected_values_hash: Hash256([9u8; 32]),
        ..payload
    }))]
    #[case::request(|payload| ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
        request: dtos::ForeignChainRpcRequest::Ethereum(dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([9u8; 32]),
            extractors: [dtos::EvmExtractor::BlockHash].into(),
            finality: dtos::EvmFinality::Finalized,
        }),
        ..payload
    }))]
    #[case::v1_payload(|payload: ForeignTxSignPayloadV2| ForeignTxSignPayload::V1(ForeignTxSignPayloadV1 {
        request: payload.request,
        values: foreign_chain::test_utils::ethereum_request(dtos::PublicKey::Ed25519([7u8; 32].into())).expected_values,
    }))]
    fn respond_read_rpc__should_reject_a_signature_over_another_payload(
        #[case] signed_payload: fn(ForeignTxSignPayloadV2) -> ForeignTxSignPayload,
    ) {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let payload_hash = signed_payload(payload_for(yield_id, VERIFIED))
            .compute_msg_hash()
            .unwrap();
        let signature = foreign_chain::test_utils::sign_payload_hash(&secret_key, &payload_hash);

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(result, Err(Error::Respond(RespondError::InvalidSignature)));
        assert!(is_pending(&contract, &yield_id));
    }

    #[rstest]
    #[case::domain_0_request_signed_by_domain_1(DomainId(0), DomainId(1))]
    #[case::domain_1_request_signed_by_domain_0(DomainId(1), DomainId(0))]
    fn respond_read_rpc__should_reject_a_signature_under_the_key_of_another_domain(
        #[case] request_domain: DomainId,
        #[case] signing_domain: DomainId,
    ) {
        // Given
        let TwoDomainSetup {
            mut contract,
            secret_keys,
        } = foreign_chain::test_utils::setup_with_two_foreign_tx_domains();
        let [yield_id] = submit_requests_to(&mut contract, request_domain);
        let signature = sign(
            &secret_keys[&signing_domain],
            payload_for(yield_id, VERIFIED),
        );

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(result, Err(Error::Respond(RespondError::InvalidSignature)));
        assert!(is_pending(&contract, &yield_id));
    }

    #[test]
    fn respond_read_rpc__should_reject_a_signature_of_another_scheme() {
        // Given
        let RespondSetup { mut contract, .. } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = dtos::SignatureResponse::Ed25519 {
            signature: dtos::Ed25519Signature::from([7u8; 64]),
        };

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(
            result,
            Err(Error::Respond(RespondError::SignatureSchemeMismatch { .. }))
        );
        assert!(is_pending(&contract, &yield_id));
    }

    #[rstest]
    #[case::answered(answer)]
    #[case::timed_out(time_out)]
    fn respond_read_rpc__should_fail_with_request_not_found_for_a_resolved_yield(
        #[case] resolve: fn(&mut MpcContract, YieldId, dtos::SignatureResponse),
    ) {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, VERIFIED));
        resolve(&mut contract, yield_id, signature.clone());

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidParameters(InvalidParameters::RequestNotFound))
        );
    }

    #[test]
    fn respond_read_rpc__should_fail_with_request_not_found_for_an_unknown_yield() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [pending] = submit_requests(&mut contract);
        let unknown = YieldId([9u8; 32]);
        let signature = sign(&secret_key, payload_for(unknown, VERIFIED));

        // When
        let result = contract.respond_read_rpc(unknown, VERIFIED, signature);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidParameters(InvalidParameters::RequestNotFound))
        );
        assert!(is_pending(&contract, &pending));
    }

    #[test]
    fn respond_read_rpc__should_leave_the_entry_to_the_timeout_callback_when_the_yield_is_gone() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, VERIFIED));
        // A new mocked blockchain holds no yields, so it refuses the resume as the runtime does
        // after a timeout.
        test_utils::with_active_participant_and_attested_context(&contract);

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidParameters(InvalidParameters::RequestNotFound))
        );
        assert!(is_pending(&contract, &yield_id));
    }

    #[test]
    fn respond_read_rpc__should_accept_a_response_while_resharing() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let ProtocolContractState::Running(ref state) = contract.protocol_state else {
            panic!("expected Running state");
        };
        let proposal =
            ProposedGovernanceThresholdParameters::new(state.parameters.clone(), BTreeMap::new());
        test_utils::vote_into_resharing(&mut contract, &proposal);
        test_utils::with_active_participant_and_attested_context(&contract);
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, VERIFIED));

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(result, Ok(()));
    }

    #[test]
    fn respond_read_rpc__should_reject_a_response_while_the_contract_does_not_accept_requests() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, VERIFIED));
        contract.accept_requests = false;

        // When
        let result = contract.respond_read_rpc(yield_id, VERIFIED, signature);

        // Then
        assert_matches!(result, Err(Error::TeeError(TeeError::TeeValidationFailed)));
        assert!(is_pending(&contract, &yield_id));
    }

    #[test]
    #[should_panic(expected = "Caller must be an attested participant")]
    fn respond_read_rpc__should_reject_a_caller_that_is_not_an_attested_participant() {
        // Given
        let RespondSetup {
            mut contract,
            secret_key,
        } = setup_with_an_attested_participant_calling();
        let [yield_id] = submit_requests(&mut contract);
        let signature = sign(&secret_key, payload_for(yield_id, VERIFIED));
        let outsider = AccountId::from_str("outsider.near").unwrap();
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(outsider.clone())
                .predecessor_account_id(outsider)
                .attached_deposit(NearToken::from_yoctonear(1))
                .build()
        );

        // When
        let _ = contract.respond_read_rpc(yield_id, VERIFIED, signature);
    }
}
