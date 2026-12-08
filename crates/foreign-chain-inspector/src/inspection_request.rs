use near_mpc_contract_interface::types as dtos;

use crate::aptos::AptosTransactionHash;
use crate::aptos::inspector::{AptosExtractor, AptosFinality};
use crate::bitcoin::BitcoinTransactionHash;
use crate::bitcoin::inspector::BitcoinExtractor;
use crate::contract_interface_conversions::ConversionError;
use crate::evm::inspector::EvmExtractor;
use crate::starknet::StarknetTransactionHash;
use crate::starknet::inspector::{StarknetExtractor, StarknetFinality};
use crate::sui::SuiTransactionDigest;
use crate::sui::inspector::{SuiExtractor, SuiFinality};
use crate::svm::SvmTransactionSignature;
use crate::svm::inspector::{SvmExtractor, SvmFinality};
use crate::{BlockConfirmations, EthereumFinality};

/// A contract request in the argument types of a [`ForeignChainInspector`](crate::ForeignChainInspector).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionRequest<TransactionId, Finality, Extractor> {
    pub tx_id: TransactionId,
    pub finality: Finality,
    pub extractors: Vec<Extractor>,
}

/// Generic over the transaction hash, because every EVM chain has its own hash type.
impl<TransactionHash> TryFrom<&dtos::EvmRpcRequest>
    for InspectionRequest<TransactionHash, EthereumFinality, EvmExtractor>
where
    TransactionHash: From<[u8; 32]>,
{
    type Error = ConversionError;
    fn try_from(request: &dtos::EvmRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.into(),
            finality: request.finality.clone().try_into()?,
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

impl TryFrom<&dtos::SvmRpcRequest>
    for InspectionRequest<SvmTransactionSignature, SvmFinality, SvmExtractor>
{
    type Error = ConversionError;
    fn try_from(request: &dtos::SvmRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.into(),
            finality: request.finality.clone().try_into()?,
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

impl TryFrom<&dtos::BitcoinRpcRequest>
    for InspectionRequest<BitcoinTransactionHash, BlockConfirmations, BitcoinExtractor>
{
    type Error = ConversionError;
    fn try_from(request: &dtos::BitcoinRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.into(),
            finality: request.confirmations.0.into(),
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

impl TryFrom<&dtos::StarknetRpcRequest>
    for InspectionRequest<StarknetTransactionHash, StarknetFinality, StarknetExtractor>
{
    type Error = ConversionError;
    fn try_from(request: &dtos::StarknetRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.0.into(),
            finality: request.finality.clone().try_into()?,
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

impl TryFrom<&dtos::AptosRpcRequest>
    for InspectionRequest<AptosTransactionHash, AptosFinality, AptosExtractor>
{
    type Error = ConversionError;
    fn try_from(request: &dtos::AptosRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.into(),
            finality: request.finality.clone().try_into()?,
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

impl TryFrom<&dtos::SuiRpcRequest>
    for InspectionRequest<SuiTransactionDigest, SuiFinality, SuiExtractor>
{
    type Error = ConversionError;
    fn try_from(request: &dtos::SuiRpcRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            tx_id: request.tx_id.0.into(),
            finality: request.finality.clone().try_into()?,
            extractors: convert_extractors(&request.extractors)?,
        })
    }
}

fn convert_extractors<'a, ContractExtractor, Extractor>(
    extractors: impl IntoIterator<Item = &'a ContractExtractor>,
) -> Result<Vec<Extractor>, ConversionError>
where
    ContractExtractor: Clone + 'a,
    Extractor: TryFrom<ContractExtractor, Error = ConversionError>,
{
    extractors
        .into_iter()
        .cloned()
        .map(Extractor::try_from)
        .collect()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::ethereum::EthereumTransactionHash;
    use near_mpc_contract_interface::types::{StarknetFelt, SvmAddress};

    #[test]
    fn inspection_request__should_convert_an_evm_request() {
        // Given
        let request = dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([1; 32]),
            extractors: [
                dtos::EvmExtractor::BlockHash,
                dtos::EvmExtractor::Log { log_index: 3 },
            ]
            .into(),
            finality: dtos::EvmFinality::Safe,
        };

        // When
        let converted = InspectionRequest::try_from(&request).unwrap();

        // Then
        let expected = InspectionRequest {
            tx_id: EthereumTransactionHash::from([1; 32]),
            finality: EthereumFinality::Safe,
            extractors: vec![EvmExtractor::BlockHash, EvmExtractor::Log { log_index: 3 }],
        };
        assert_eq!(converted, expected);
    }

    #[test]
    fn inspection_request__should_convert_an_svm_request() {
        // Given
        let pubkey = SvmAddress([2; 32]);
        let request = dtos::SvmRpcRequest {
            tx_id: dtos::SvmTxId([1; 64]),
            finality: dtos::SvmFinality::Confirmed,
            extractors: [
                dtos::SvmExtractor::InnerInstruction {
                    instruction_index: 4,
                    inner_instruction_index: 5,
                },
                dtos::SvmExtractor::AccountState {
                    pubkey: pubkey.clone(),
                },
            ]
            .into(),
        };

        // When
        let converted = InspectionRequest::try_from(&request).unwrap();

        // Then
        let expected = InspectionRequest {
            tx_id: SvmTransactionSignature::from([1; 64]),
            finality: SvmFinality::Confirmed,
            extractors: vec![
                SvmExtractor::InnerInstruction {
                    instruction_index: 4,
                    inner_instruction_index: 5,
                },
                SvmExtractor::AccountState { pubkey },
            ],
        };
        assert_eq!(converted, expected);
    }

    #[test]
    fn inspection_request__should_convert_a_starknet_request() {
        // Given
        let request = dtos::StarknetRpcRequest {
            tx_id: dtos::StarknetTxId(StarknetFelt([1; 32])),
            finality: dtos::StarknetFinality::AcceptedOnL1,
            extractors: [
                dtos::StarknetExtractor::BlockHash,
                dtos::StarknetExtractor::Log { log_index: 3 },
            ]
            .into(),
        };

        // When
        let converted = InspectionRequest::try_from(&request).unwrap();

        // Then
        let expected = InspectionRequest {
            tx_id: StarknetTransactionHash::from([1; 32]),
            finality: StarknetFinality::AcceptedOnL1,
            extractors: vec![
                StarknetExtractor::BlockHash,
                StarknetExtractor::Log { log_index: 3 },
            ],
        };
        assert_eq!(converted, expected);
    }

    #[test]
    fn inspection_request__should_convert_an_aptos_request() {
        // Given
        let request = dtos::AptosRpcRequest {
            tx_id: dtos::AptosTxId([1; 32]),
            finality: dtos::AptosFinality::Committed,
            extractors: [dtos::AptosExtractor::Event { event_index: 3 }].into(),
        };

        // When
        let converted = InspectionRequest::try_from(&request).unwrap();

        // Then
        let expected = InspectionRequest {
            tx_id: AptosTransactionHash::from([1; 32]),
            finality: AptosFinality::Committed,
            extractors: vec![AptosExtractor::Event { event_index: 3 }],
        };
        assert_eq!(converted, expected);
    }

    #[test]
    fn inspection_request__should_convert_a_sui_request() {
        // Given
        let request = dtos::SuiRpcRequest {
            tx_id: dtos::SuiTxId([1; 32]),
            finality: dtos::SuiFinality::Checkpointed,
            extractors: [dtos::SuiExtractor::Event { event_index: 3 }].into(),
        };

        // When
        let converted = InspectionRequest::try_from(&request).unwrap();

        // Then
        let expected = InspectionRequest {
            tx_id: SuiTransactionDigest::from([1; 32]),
            finality: SuiFinality::Checkpointed,
            extractors: vec![SuiExtractor::Event { event_index: 3 }],
        };
        assert_eq!(converted, expected);
    }
}
