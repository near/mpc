use crate::errors::{Error, InvalidParameters, InvalidState, RequestError};
use crate::events::MpcContractEvent;
use crate::pending_read_rpc_requests::PendingReadRpcRequest;
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::deposits::SIGN_DEPOSIT_YOCTONEAR;
use near_mpc_contract_interface::events::ReadRpcYieldCreated;
use near_mpc_contract_interface::method_names;
use near_mpc_contract_interface::types::{self as dtos, YieldId};
use near_mpc_sdk::foreign_chain::validation;
use near_sdk::{
    FunctionError, Gas, GasWeight, NearToken, PromiseError, PromiseOrValue, env, log, near,
};

#[near]
impl MpcContract {
    /// Requests a signed [`dtos::ReadRpcResponse`] from the MPC nodes for a foreign chain
    /// transaction. Without a response, the request times out like
    /// [`verify_foreign_transaction`](Self::verify_foreign_transaction).
    ///
    /// [`dtos::ReadRpcRequestArgs::domain_public_key`] must be the root public key of a foreign
    /// transaction domain. The contract announces the [`YieldId`] of the request and the domain
    /// in a [`ReadRpcYieldCreated`] event.
    #[payable]
    pub fn read_rpc(&mut self, request: dtos::ReadRpcRequestArgs) {
        // `expected_values` has no size cap and could exceed the NEAR log limit.
        log!(
            "read_rpc: predecessor={:?}, request={:?}",
            env::predecessor_account_id(),
            request.request
        );

        let domain_id = self
            .domain_id_of(&request.domain_public_key)
            .unwrap_or_else(|err| err.panic());
        self.check_request_preconditions(
            domain_id,
            dtos::DomainPurpose::ForeignTx,
            Gas::from_tgas(self.config.sign_call_gas_attachment_requirement_tera_gas),
            NearToken::from_yoctonear(SIGN_DEPOSIT_YOCTONEAR),
        );
        self.require_foreign_chain_available(request.request.chain());

        let request = validation::validate_read_rpc_request(request).unwrap_or_else(|err| {
            env::panic_str(&InvalidParameters::InvalidReadRpcRequest(err).to_string())
        });
        // Gives the same hash as `dtos::hash_expected_values`. The host function costs less gas
        // and wasm size.
        let expected_values_hash = borsh::to_vec(request.expected_values())
            .map(|encoded| dtos::Hash256(env::sha256_array(&encoded)))
            .unwrap_or_else(|err| {
                env::panic_str(
                    &InvalidParameters::MalformedPayload {
                        reason: err.to_string(),
                    }
                    .to_string(),
                )
            });

        let yield_id = self.pending_read_rpc_requests.take_next_yield_id();
        let callback_args = serde_json::to_vec(&(yield_id,)).unwrap();
        let callback_gas = Gas::from_tgas(
            self.config
                .return_signature_and_clean_state_on_success_call_tera_gas,
        );
        let Some(promise_index) = env::promise_yield_create_with_id(
            method_names::RETURN_READ_RPC_AND_CLEAN_STATE_ON_TIMEOUT,
            callback_args,
            NearToken::ZERO,
            callback_gas,
            GasWeight(0),
            &yield_id.0,
        ) else {
            env::panic_str(&RequestError::YieldIdAlreadyPending.to_string());
        };

        self.pending_read_rpc_requests.insert(
            yield_id,
            PendingReadRpcRequest {
                request: request.into_args().request,
                domain_id,
                expected_values_hash,
                request_block_height: dtos::BlockHeight::from(env::block_height()),
            },
        );
        MpcContractEvent::ReadRpcYieldCreated(ReadRpcYieldCreated {
            yield_id,
            domain_id,
        })
        .emit();

        env::promise_return(promise_index);
    }

    /// Yield callback of a [`read_rpc`](Self::read_rpc) request. Returns the response to the
    /// caller. On timeout, removes only the request stored under `yield_id` and fails the
    /// caller's transaction.
    #[private]
    pub fn return_read_rpc_and_clean_state_on_timeout(
        &mut self,
        yield_id: YieldId,
        #[callback_result] response: Result<dtos::ReadRpcResponse, PromiseError>,
    ) -> PromiseOrValue<dtos::ReadRpcResponse> {
        match response {
            Ok(response) => PromiseOrValue::Value(response),
            Err(_) => {
                self.pending_read_rpc_requests.remove(&yield_id);
                let promise = Self::ext_self()
                    .with_static_gas(Gas::from_tgas(self.config.fail_on_timeout_tera_gas))
                    .with_unused_gas_weight(0)
                    .fail_on_timeout();
                PromiseOrValue::Promise(promise.as_return())
            }
        }
    }
}

impl MpcContract {
    fn domain_id_of(&self, public_key: &dtos::PublicKey) -> Result<dtos::DomainId, Error> {
        self.protocol_state
            .current_keyset()
            .ok_or(InvalidState::ProtocolStateNotRunningNorResharing)?
            .domain_id_of(public_key)
            .ok_or_else(|| InvalidParameters::UnknownDomainPublicKey.into())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api::foreign_chain;
    use crate::api::test_utils;
    use dtos::{
        DomainId, DomainPurpose, Ed25519PublicKey, EvmExtractedValue, EvmExtractor, EvmFinality,
        EvmRpcRequest, EvmTxId, ExtractedValue, ForeignChain, ForeignChainRpcRequest, Hash256,
        Protocol, StarknetExtractedValue, StarknetExtractor, StarknetFelt, StarknetFinality,
        StarknetRpcRequest, StarknetTxId,
    };
    use near_mpc_contract_interface::events::EVENT_JSON_PREFIX;
    use near_sdk::testing_env;
    use rand::SeedableRng;
    use rstest::rstest;

    const FELT_OUTSIDE_THE_FIELD: StarknetFelt = StarknetFelt([0xff; 32]);
    const FELT_IN_THE_FIELD: StarknetFelt = StarknetFelt([0x07; 32]);

    struct RunningContract {
        contract: MpcContract,
        domain_public_key: dtos::PublicKey,
    }

    fn running_contract(
        purpose: DomainPurpose,
        available_chains: impl IntoIterator<Item = ForeignChain>,
    ) -> RunningContract {
        let mut rng = rand::rngs::StdRng::from_seed([42u8; 32]);
        let (context, mut contract, _secret_key) =
            test_utils::basic_setup_with_protocol(Protocol::CaitSith, purpose, &mut rng);
        foreign_chain::test_utils::make_chains_available(&mut contract, available_chains, &mut rng);
        testing_env!(context);
        let domain_public_key = contract.public_key(Some(DomainId::default())).unwrap();
        RunningContract {
            contract,
            domain_public_key,
        }
    }

    fn ethereum_request(domain_public_key: dtos::PublicKey) -> dtos::ReadRpcRequestArgs {
        dtos::ReadRpcRequestArgs {
            request: ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
                tx_id: EvmTxId([7u8; 32]),
                extractors: [EvmExtractor::BlockHash].into(),
                finality: EvmFinality::Finalized,
            }),
            domain_public_key,
            expected_values: vec![ExtractedValue::EvmExtractedValue(
                EvmExtractedValue::BlockHash(Hash256([42u8; 32])),
            )],
        }
    }

    fn expected_pending_request(request: dtos::ReadRpcRequestArgs) -> PendingReadRpcRequest {
        PendingReadRpcRequest {
            expected_values_hash: dtos::hash_expected_values(&request.expected_values).unwrap(),
            request: request.request,
            domain_id: DomainId::default(),
            request_block_height: dtos::BlockHeight::from(env::block_height()),
        }
    }

    fn announced_yield_ids() -> Vec<YieldId> {
        near_sdk::test_utils::get_logs()
            .iter()
            .filter_map(|line| ReadRpcYieldCreated::from_log_line(line))
            .map(|event| event.yield_id)
            .collect()
    }

    #[test]
    fn read_rpc__should_store_the_request_and_announce_one_event() {
        // Given
        let RunningContract {
            mut contract,
            domain_public_key,
        } = running_contract(DomainPurpose::ForeignTx, [ForeignChain::Ethereum]);
        let request = ethereum_request(domain_public_key);

        // When
        contract.read_rpc(request.clone());

        // Then
        let first_yield_id = YieldId(env::sha256_array(
            [b"read_rpc".as_slice(), &0u64.to_le_bytes()].concat(),
        ));
        let events: Vec<Option<ReadRpcYieldCreated>> = near_sdk::test_utils::get_logs()
            .iter()
            .filter(|line| line.starts_with(EVENT_JSON_PREFIX))
            .map(|line| ReadRpcYieldCreated::from_log_line(line))
            .collect();
        assert_eq!(
            events,
            vec![Some(ReadRpcYieldCreated {
                yield_id: first_yield_id,
                domain_id: DomainId::default(),
            })]
        );
        assert_eq!(
            contract.pending_read_rpc_requests.get(&first_yield_id),
            Some(&expected_pending_request(request))
        );
    }

    #[test]
    #[should_panic(expected = "The provided public key is not the root public key of any domain.")]
    fn read_rpc__should_reject_an_unknown_public_key() {
        // Given
        let RunningContract { mut contract, .. } =
            running_contract(DomainPurpose::ForeignTx, [ForeignChain::Ethereum]);
        let unknown_key = dtos::PublicKey::Ed25519(Ed25519PublicKey::from([7u8; 32]));

        // When
        contract.read_rpc(ethereum_request(unknown_key));
    }

    #[test]
    #[should_panic(expected = "this method requires ForeignTx")]
    fn read_rpc__should_reject_the_key_of_a_domain_with_another_purpose() {
        // Given
        let RunningContract {
            mut contract,
            domain_public_key,
        } = running_contract(DomainPurpose::Sign, [ForeignChain::Ethereum]);

        // When
        contract.read_rpc(ethereum_request(domain_public_key));
    }

    #[test]
    #[should_panic(expected = "Requested foreign chain, Ethereum, is not available.")]
    fn read_rpc__should_reject_an_unavailable_chain() {
        // Given
        let RunningContract {
            mut contract,
            domain_public_key,
        } = running_contract(DomainPurpose::ForeignTx, [ForeignChain::Solana]);

        // When
        contract.read_rpc(ethereum_request(domain_public_key));
    }

    #[rstest]
    #[case::starknet_tx_id(FELT_OUTSIDE_THE_FIELD, FELT_IN_THE_FIELD)]
    #[case::starknet_felt(FELT_IN_THE_FIELD, FELT_OUTSIDE_THE_FIELD)]
    #[should_panic(expected = "Invalid read_rpc request")]
    fn read_rpc__should_reject_a_value_outside_its_chain_range(
        #[case] tx_id: StarknetFelt,
        #[case] expected_block_hash: StarknetFelt,
    ) {
        // Given
        let RunningContract {
            mut contract,
            domain_public_key,
        } = running_contract(DomainPurpose::ForeignTx, [ForeignChain::Starknet]);
        let request = dtos::ReadRpcRequestArgs {
            request: ForeignChainRpcRequest::Starknet(StarknetRpcRequest {
                tx_id: StarknetTxId(tx_id),
                finality: StarknetFinality::AcceptedOnL2,
                extractors: [StarknetExtractor::BlockHash].into(),
            }),
            domain_public_key,
            expected_values: vec![ExtractedValue::StarknetExtractedValue(
                StarknetExtractedValue::BlockHash(expected_block_hash),
            )],
        };

        // When
        contract.read_rpc(request);
    }

    #[test]
    fn read_rpc__should_remove_only_its_own_entry_on_timeout() {
        // Given
        let RunningContract {
            mut contract,
            domain_public_key,
        } = running_contract(DomainPurpose::ForeignTx, [ForeignChain::Ethereum]);
        let request = ethereum_request(domain_public_key);
        contract.read_rpc(request.clone());
        contract.read_rpc(request.clone());
        let [timed_out, still_pending] = announced_yield_ids()[..] else {
            panic!("expected one event per request");
        };

        // When
        let result = contract
            .return_read_rpc_and_clean_state_on_timeout(timed_out, Err(PromiseError::Failed));

        // Then
        // assert_matches! requires Debug. PromiseOrValue does not implement Debug.
        assert!(matches!(result, PromiseOrValue::Promise(_)));
        assert_eq!(contract.pending_read_rpc_requests.get(&timed_out), None);
        assert_eq!(
            contract.pending_read_rpc_requests.get(&still_pending),
            Some(&expected_pending_request(request))
        );
    }

    #[test]
    fn return_read_rpc_and_clean_state_on_timeout__should_return_the_response_to_the_caller() {
        // Given
        let RunningContract { mut contract, .. } =
            running_contract(DomainPurpose::ForeignTx, [ForeignChain::Ethereum]);
        let yield_id = YieldId([3u8; 32]);
        let response = dtos::ReadRpcResponse {
            payload_hash: Hash256([1u8; 32]),
            signature: dtos::SignatureResponse::Ed25519 {
                signature: dtos::Ed25519Signature::from([2u8; 64]),
            },
            request_block_height: dtos::BlockHeight::from(env::block_height()),
            yield_id,
            outcome: dtos::ReadRpcOutcome::Verified {},
        };

        // When
        let result =
            contract.return_read_rpc_and_clean_state_on_timeout(yield_id, Ok(response.clone()));

        // Then
        let PromiseOrValue::Value(returned) = result else {
            panic!("expected the response as a value");
        };
        assert_eq!(returned, response);
    }
}
