use near_mpc_contract_interface::types::{
    ExtractedValue, ForeignChainRpcRequest, PublicKey, ReadRpcRequestArgs, StarknetExtractedValue,
    StarknetFelt,
};

/// Wraps a [`ReadRpcRequestArgs`] that passed [`validate_read_rpc_request`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ValidatedReadRpcRequest(ReadRpcRequestArgs);

impl ValidatedReadRpcRequest {
    pub fn request(&self) -> &ForeignChainRpcRequest {
        &self.0.request
    }

    pub fn domain_public_key(&self) -> &PublicKey {
        &self.0.domain_public_key
    }

    pub fn expected_values(&self) -> &[ExtractedValue] {
        &self.0.expected_values
    }

    pub fn into_args(self) -> ReadRpcRequestArgs {
        self.0
    }
}

/// Reasons a [`ReadRpcRequestArgs`] fails [`validate_read_rpc_request`].
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum ReadRpcRequestValidationError {
    #[error("the Starknet transaction id is outside the field")]
    StarknetTxIdOutsideField,
    #[error("got {expected_values} expected values for {extractors} extractors")]
    WrongExpectedValueCount {
        extractors: usize,
        expected_values: usize,
    },
    /// Also covers a request or value variant that this SDK version does not know.
    #[error("the request's chain does not support expected value {index}")]
    ValueForAnotherChain { index: usize },
    #[error("expected value {index} has a variant that this SDK version does not know")]
    UnknownValueVariant { index: usize },
    #[error("expected value {index} has a Starknet felt outside the field")]
    StarknetFeltOutsideField { index: usize },
}

/// Encodes 2^251 + 17 * 2^192 + 1 in big endian bytes to match [`StarknetFelt`].
const STARKNET_FIELD_PRIME: [u8; 32] = [
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Checks a [`ReadRpcRequestArgs`] against the rules of its request's chain.
///
/// [`ReadRpcRequestArgs::expected_values`] must have one value per extractor of the request.
/// Each value must belong to the request's chain.
/// A Starknet transaction id and every [`StarknetFelt`] in a Starknet value must be less than
/// the field prime.
/// This function does not check [`ReadRpcRequestArgs::domain_public_key`].
pub fn validate_read_rpc_request(
    args: ReadRpcRequestArgs,
) -> Result<ValidatedReadRpcRequest, ReadRpcRequestValidationError> {
    check_request(&args.request)?;
    check_expected_values(&args.request, &args.expected_values)?;
    Ok(ValidatedReadRpcRequest(args))
}

fn check_request(request: &ForeignChainRpcRequest) -> Result<(), ReadRpcRequestValidationError> {
    match request {
        ForeignChainRpcRequest::Starknet(request) if !is_in_starknet_field(&request.tx_id.0) => {
            Err(ReadRpcRequestValidationError::StarknetTxIdOutsideField)
        }
        _ => Ok(()),
    }
}

fn check_expected_values(
    request: &ForeignChainRpcRequest,
    expected_values: &[ExtractedValue],
) -> Result<(), ReadRpcRequestValidationError> {
    let extractors = request.extractor_count();
    if expected_values.len() != extractors {
        return Err(ReadRpcRequestValidationError::WrongExpectedValueCount {
            extractors,
            expected_values: expected_values.len(),
        });
    }
    expected_values
        .iter()
        .enumerate()
        .try_for_each(|(index, value)| check_value(request, index, value))
}

fn check_value(
    request: &ForeignChainRpcRequest,
    index: usize,
    value: &ExtractedValue,
) -> Result<(), ReadRpcRequestValidationError> {
    match (request, value) {
        (ForeignChainRpcRequest::Starknet(_), ExtractedValue::StarknetExtractedValue(value)) => {
            check_starknet_value(index, value)
        }
        (
            ForeignChainRpcRequest::Abstract(_)
            | ForeignChainRpcRequest::Ethereum(_)
            | ForeignChainRpcRequest::Bnb(_)
            | ForeignChainRpcRequest::Base(_)
            | ForeignChainRpcRequest::Arbitrum(_)
            | ForeignChainRpcRequest::Polygon(_)
            | ForeignChainRpcRequest::HyperEvm(_)
            | ForeignChainRpcRequest::Avalanche(_)
            | ForeignChainRpcRequest::Adi(_),
            ExtractedValue::EvmExtractedValue(_),
        )
        | (
            ForeignChainRpcRequest::Solana(_) | ForeignChainRpcRequest::Fogo(_),
            ExtractedValue::SvmExtractedValue(_),
        )
        | (ForeignChainRpcRequest::Bitcoin(_), ExtractedValue::BitcoinExtractedValue(_))
        | (ForeignChainRpcRequest::Ton(_), ExtractedValue::TonExtractedValue(_))
        | (ForeignChainRpcRequest::Aptos(_), ExtractedValue::AptosExtractedValue(_))
        | (ForeignChainRpcRequest::Sui(_), ExtractedValue::SuiExtractedValue(_)) => Ok(()),
        _ => Err(ReadRpcRequestValidationError::ValueForAnotherChain { index }),
    }
}

fn check_starknet_value(
    index: usize,
    value: &StarknetExtractedValue,
) -> Result<(), ReadRpcRequestValidationError> {
    let all_in_field = match value {
        StarknetExtractedValue::BlockHash(block_hash) => is_in_starknet_field(block_hash),
        StarknetExtractedValue::Log(log) => [&log.block_hash, &log.from_address]
            .into_iter()
            .chain(&log.keys)
            .chain(&log.data)
            .all(is_in_starknet_field),
        _ => return Err(ReadRpcRequestValidationError::UnknownValueVariant { index }),
    };
    if all_in_field {
        Ok(())
    } else {
        Err(ReadRpcRequestValidationError::StarknetFeltOutsideField { index })
    }
}

fn is_in_starknet_field(felt: &StarknetFelt) -> bool {
    felt.0 < STARKNET_FIELD_PRIME
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::foreign_chain::test_fixtures::{Scheme, domain_public_key, ethereum_request};
    use near_mpc_contract_interface::types::{
        AptosAddress, AptosEvent, AptosExtractedValue, AptosExtractor, AptosFinality,
        AptosRpcRequest, AptosTxId, EvmExtractedValue, EvmExtractor, EvmFinality, EvmRpcRequest,
        EvmTxId, Hash256, StarknetExtractor, StarknetFinality, StarknetLog, StarknetRpcRequest,
        StarknetTxId, SuiAddress, SuiEvent, SuiExtractedValue, SuiExtractor, SuiFinality,
        SuiRpcRequest, SuiTxId, SvmAccount, SvmAddress, SvmExtractedValue, SvmExtractor,
        SvmFinality, SvmRpcRequest, SvmTxId, TonAddress, TonCellBody, TonExtractedValue,
        TonExtractor, TonFinality, TonLog, TonRpcRequest, TonTxId,
    };
    use rstest::rstest;

    const LARGEST_FELT: &str = "0800000000000011000000000000000000000000000000000000000000000000";
    const FIELD_PRIME: &str = "0800000000000011000000000000000000000000000000000000000000000001";

    fn felt(hex: &str) -> StarknetFelt {
        StarknetFelt(
            hex::decode(hex)
                .expect("test felts are valid hex")
                .try_into()
                .expect("test felts are 32 bytes"),
        )
    }

    fn read_rpc_args(
        request: ForeignChainRpcRequest,
        expected_values: Vec<ExtractedValue>,
    ) -> ReadRpcRequestArgs {
        ReadRpcRequestArgs {
            request,
            domain_public_key: domain_public_key(Scheme::Ed25519),
            expected_values,
        }
    }

    fn starknet_request_with_tx_id(
        tx_id: StarknetFelt,
        extractors: usize,
    ) -> ForeignChainRpcRequest {
        ForeignChainRpcRequest::Starknet(StarknetRpcRequest {
            tx_id: StarknetTxId(tx_id),
            finality: StarknetFinality::AcceptedOnL2,
            extractors: vec![StarknetExtractor::Log { log_index: 0 }; extractors]
                .try_into()
                .expect("test requests stay within the extractor limit"),
        })
    }

    fn starknet_request(extractors: usize) -> ForeignChainRpcRequest {
        starknet_request_with_tx_id(StarknetFelt([1; 32]), extractors)
    }

    fn starknet_log() -> StarknetLog {
        StarknetLog {
            block_hash: StarknetFelt([2; 32]),
            block_number: 7,
            data: vec![StarknetFelt([3; 32])],
            from_address: StarknetFelt([4; 32]),
            keys: vec![StarknetFelt([5; 32])],
        }
    }

    fn starknet_value(log: StarknetLog) -> ExtractedValue {
        ExtractedValue::StarknetExtractedValue(StarknetExtractedValue::Log(log))
    }

    fn evm_request() -> EvmRpcRequest {
        EvmRpcRequest {
            tx_id: EvmTxId([1; 32]),
            extractors: [EvmExtractor::BlockHash].into(),
            finality: EvmFinality::Finalized,
        }
    }

    fn evm_value() -> ExtractedValue {
        ExtractedValue::EvmExtractedValue(EvmExtractedValue::BlockHash(Hash256([6; 32])))
    }

    fn svm_request() -> SvmRpcRequest {
        SvmRpcRequest {
            tx_id: SvmTxId([1; 64]),
            finality: SvmFinality::Finalized,
            extractors: [SvmExtractor::AccountState {
                pubkey: SvmAddress([2; 32]),
            }]
            .into(),
        }
    }

    fn svm_value() -> ExtractedValue {
        ExtractedValue::SvmExtractedValue(SvmExtractedValue::AccountState(SvmAccount {
            owner: SvmAddress([3; 32]),
            data: vec![4],
        }))
    }

    fn ton_request() -> ForeignChainRpcRequest {
        ForeignChainRpcRequest::Ton(TonRpcRequest {
            tx_id: TonTxId([1; 32]),
            account: ton_address(),
            finality: TonFinality::MasterchainIncluded,
            extractors: [TonExtractor::Log { message_index: 0 }].into(),
        })
    }

    fn ton_address() -> TonAddress {
        TonAddress {
            workchain: 0,
            hash: Hash256([2; 32]),
        }
    }

    fn ton_value() -> ExtractedValue {
        ExtractedValue::TonExtractedValue(TonExtractedValue::Log(TonLog {
            from_address: ton_address(),
            body: TonCellBody::new([].into(), 0).expect("an empty cell body is valid"),
            body_refs: [].into(),
        }))
    }

    fn aptos_request() -> ForeignChainRpcRequest {
        ForeignChainRpcRequest::Aptos(AptosRpcRequest {
            tx_id: AptosTxId([1; 32]),
            finality: AptosFinality::Committed,
            extractors: [AptosExtractor::Event { event_index: 0 }].into(),
        })
    }

    fn aptos_value() -> ExtractedValue {
        ExtractedValue::AptosExtractedValue(AptosExtractedValue::Event(AptosEvent {
            account_address: AptosAddress([2; 32]),
            sequence_number: 0,
            type_tag: "0x1::coin::Deposit".to_string(),
            data: "{}".to_string(),
        }))
    }

    fn sui_request() -> ForeignChainRpcRequest {
        ForeignChainRpcRequest::Sui(SuiRpcRequest {
            tx_id: SuiTxId([1; 32]),
            finality: SuiFinality::Checkpointed,
            extractors: [SuiExtractor::Event { event_index: 0 }].into(),
        })
    }

    fn sui_value() -> ExtractedValue {
        ExtractedValue::SuiExtractedValue(SuiExtractedValue::Event(SuiEvent {
            package_id: SuiAddress([2; 32]),
            transaction_module: "bridge".to_string(),
            sender: SuiAddress([3; 32]),
            type_tag: "0x2::bridge::Deposit".to_string(),
            bcs: vec![4],
        }))
    }

    #[rstest]
    #[case::abstract_(ForeignChainRpcRequest::Abstract(evm_request()), evm_value())]
    #[case::ethereum(ForeignChainRpcRequest::Ethereum(evm_request()), evm_value())]
    #[case::bnb(ForeignChainRpcRequest::Bnb(evm_request()), evm_value())]
    #[case::base(ForeignChainRpcRequest::Base(evm_request()), evm_value())]
    #[case::arbitrum(ForeignChainRpcRequest::Arbitrum(evm_request()), evm_value())]
    #[case::polygon(ForeignChainRpcRequest::Polygon(evm_request()), evm_value())]
    #[case::hyper_evm(ForeignChainRpcRequest::HyperEvm(evm_request()), evm_value())]
    #[case::avalanche(ForeignChainRpcRequest::Avalanche(evm_request()), evm_value())]
    #[case::adi(ForeignChainRpcRequest::Adi(evm_request()), evm_value())]
    #[case::solana(ForeignChainRpcRequest::Solana(svm_request()), svm_value())]
    #[case::fogo(ForeignChainRpcRequest::Fogo(svm_request()), svm_value())]
    #[case::starknet(starknet_request(1), starknet_value(starknet_log()))]
    #[case::ton(ton_request(), ton_value())]
    #[case::aptos(aptos_request(), aptos_value())]
    #[case::sui(sui_request(), sui_value())]
    fn validate_read_rpc_request__should_accept_a_value_of_the_request_chain(
        #[case] request: ForeignChainRpcRequest,
        #[case] value: ExtractedValue,
    ) {
        // Given
        let args = read_rpc_args(request, vec![value]);

        // When
        let validated = validate_read_rpc_request(args.clone()).unwrap();

        // Then
        assert_eq!(validated.into_args(), args);
    }

    #[rstest]
    #[case::no_value(0)]
    #[case::one_value_too_many(2)]
    fn validate_read_rpc_request__should_reject_a_wrong_number_of_expected_values(
        #[case] expected_values: usize,
    ) {
        // Given
        let args = read_rpc_args(
            ethereum_request(EvmTxId([1; 32])),
            vec![evm_value(); expected_values],
        );

        // When
        let result = validate_read_rpc_request(args);

        // Then
        assert_eq!(
            result,
            Err(ReadRpcRequestValidationError::WrongExpectedValueCount {
                extractors: 1,
                expected_values,
            })
        );
    }

    #[rstest]
    #[case::evm_value_for_starknet(starknet_request(1), evm_value())]
    #[case::starknet_value_for_ethereum(
        ethereum_request(EvmTxId([1; 32])),
        starknet_value(starknet_log())
    )]
    #[case::evm_value_for_solana(ForeignChainRpcRequest::Solana(svm_request()), evm_value())]
    #[case::evm_value_for_ton(ton_request(), evm_value())]
    #[case::evm_value_for_aptos(aptos_request(), evm_value())]
    #[case::evm_value_for_sui(sui_request(), evm_value())]
    fn validate_read_rpc_request__should_reject_a_value_for_another_chain(
        #[case] request: ForeignChainRpcRequest,
        #[case] value: ExtractedValue,
    ) {
        // Given
        let args = read_rpc_args(request, vec![value]);

        // When
        let result = validate_read_rpc_request(args);

        // Then
        assert_eq!(
            result,
            Err(ReadRpcRequestValidationError::ValueForAnotherChain { index: 0 })
        );
    }

    #[rstest]
    #[case::field_prime(felt(FIELD_PRIME))]
    #[case::largest_32_bytes(StarknetFelt([0xff; 32]))]
    fn validate_read_rpc_request__should_reject_a_starknet_tx_id_outside_the_field(
        #[case] tx_id: StarknetFelt,
    ) {
        // Given
        let args = read_rpc_args(starknet_request_with_tx_id(tx_id, 0), vec![]);

        // When
        let result = validate_read_rpc_request(args);

        // Then
        assert_eq!(
            result,
            Err(ReadRpcRequestValidationError::StarknetTxIdOutsideField)
        );
    }

    #[rstest]
    #[case::field_prime_as_block_hash(StarknetExtractedValue::BlockHash(felt(FIELD_PRIME)))]
    #[case::largest_32_bytes_as_block_hash(StarknetExtractedValue::BlockHash(StarknetFelt([0xff; 32])))]
    #[case::log_block_hash(StarknetExtractedValue::Log(StarknetLog {
        block_hash: felt(FIELD_PRIME),
        ..starknet_log()
    }))]
    #[case::log_from_address(StarknetExtractedValue::Log(StarknetLog {
        from_address: felt(FIELD_PRIME),
        ..starknet_log()
    }))]
    #[case::log_key(StarknetExtractedValue::Log(StarknetLog {
        keys: vec![StarknetFelt([5; 32]), felt(FIELD_PRIME)],
        ..starknet_log()
    }))]
    #[case::log_data(StarknetExtractedValue::Log(StarknetLog {
        data: vec![StarknetFelt([3; 32]), felt(FIELD_PRIME)],
        ..starknet_log()
    }))]
    fn validate_read_rpc_request__should_reject_a_starknet_felt_outside_the_field(
        #[case] outside: StarknetExtractedValue,
    ) {
        // Given
        let args = read_rpc_args(
            starknet_request(2),
            vec![
                starknet_value(starknet_log()),
                ExtractedValue::StarknetExtractedValue(outside),
            ],
        );

        // When
        let result = validate_read_rpc_request(args);

        // Then
        assert_eq!(
            result,
            Err(ReadRpcRequestValidationError::StarknetFeltOutsideField { index: 1 })
        );
    }

    #[rstest]
    #[case::zero(StarknetFelt([0; 32]))]
    #[case::largest_felt(felt(LARGEST_FELT))]
    fn validate_read_rpc_request__should_accept_starknet_felts_inside_the_field(
        #[case] inside: StarknetFelt,
    ) {
        // Given
        let args = read_rpc_args(
            starknet_request_with_tx_id(inside.clone(), 2),
            vec![
                ExtractedValue::StarknetExtractedValue(StarknetExtractedValue::BlockHash(
                    inside.clone(),
                )),
                starknet_value(StarknetLog {
                    block_hash: inside.clone(),
                    from_address: inside.clone(),
                    keys: vec![inside.clone()],
                    data: vec![inside],
                    ..starknet_log()
                }),
            ],
        );

        // When
        let validated = validate_read_rpc_request(args.clone()).unwrap();

        // Then
        assert_eq!(validated.into_args(), args);
    }
}
