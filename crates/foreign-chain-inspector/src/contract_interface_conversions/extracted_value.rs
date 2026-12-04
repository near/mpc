//! Because expected values in [`dtos::ExtractedValue`] have no maximum size,
//! [`ConversionError::ValueOfAnotherChain`] does not include the rejected value.
//! [`ConversionError::UnsupportedVariant`] includes the rejected value when the inspector has
//! no matching variant.

use near_mpc_contract_interface::types as dtos;

use super::ConversionError;
use crate::aptos::AptosExtractedValue;
use crate::bitcoin::BitcoinExtractedValue;
use crate::evm::inspector::{EvmChain, EvmExtractedValue};
use crate::starknet::StarknetExtractedValue;
use crate::sui::SuiExtractedValue;
use crate::svm::SvmExtractedValue;

impl TryFrom<dtos::ExtractedValue> for BitcoinExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::BitcoinExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "BitcoinExtractedValue",
            }),
        }
    }
}

impl<Chain: EvmChain> TryFrom<dtos::ExtractedValue> for EvmExtractedValue<Chain> {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::EvmExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "EvmExtractedValue",
            }),
        }
    }
}

impl TryFrom<dtos::ExtractedValue> for StarknetExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::StarknetExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "StarknetExtractedValue",
            }),
        }
    }
}

impl TryFrom<dtos::ExtractedValue> for AptosExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::AptosExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "AptosExtractedValue",
            }),
        }
    }
}

impl TryFrom<dtos::ExtractedValue> for SuiExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::SuiExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "SuiExtractedValue",
            }),
        }
    }
}

impl TryFrom<dtos::ExtractedValue> for SvmExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::ExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::ExtractedValue::SvmExtractedValue(value) => value.try_into(),
            _ => Err(ConversionError::ValueOfAnotherChain {
                context: "SvmExtractedValue",
            }),
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::ethereum::inspector::EthereumExtractedValue;
    use rstest::rstest;

    const REJECTED_DATA: &str = "6c6f675f64617461";

    fn evm_log() -> dtos::ExtractedValue {
        dtos::ExtractedValue::EvmExtractedValue(dtos::EvmExtractedValue::Log(dtos::EvmLog {
            removed: false,
            log_index: 0,
            transaction_index: 0,
            transaction_hash: dtos::Hash256([1; 32]),
            block_hash: dtos::Hash256([2; 32]),
            block_number: 3,
            address: dtos::Hash160([4; 20]),
            data: REJECTED_DATA.to_string(),
            topics: vec![],
        }))
    }

    fn aptos_event() -> dtos::ExtractedValue {
        dtos::ExtractedValue::AptosExtractedValue(dtos::AptosExtractedValue::Event(
            dtos::AptosEvent {
                account_address: dtos::AptosAddress([5; 32]),
                sequence_number: 0,
                type_tag: "0x1::coin::DepositEvent".to_string(),
                data: REJECTED_DATA.to_string(),
            },
        ))
    }

    fn convert<Value: TryFrom<dtos::ExtractedValue, Error = ConversionError>>(
        value: dtos::ExtractedValue,
    ) -> Result<(), ConversionError> {
        Value::try_from(value).map(drop)
    }

    #[rstest]
    #[case::evm(convert::<EthereumExtractedValue>, aptos_event(), "EvmExtractedValue")]
    #[case::starknet(convert::<StarknetExtractedValue>, evm_log(), "StarknetExtractedValue")]
    #[case::aptos(convert::<AptosExtractedValue>, evm_log(), "AptosExtractedValue")]
    #[case::sui(convert::<SuiExtractedValue>, evm_log(), "SuiExtractedValue")]
    #[case::svm(convert::<SvmExtractedValue>, evm_log(), "SvmExtractedValue")]
    fn try_from_extracted_value__should_reject_other_chain_value_without_including_it(
        #[case] convert: fn(dtos::ExtractedValue) -> Result<(), ConversionError>,
        #[case] value: dtos::ExtractedValue,
        #[case] expected_context: &str,
    ) {
        // When
        let error = convert(value).unwrap_err();

        // Then
        assert_eq!(
            error.to_string(),
            format!("expected {expected_context}, got a value from another chain")
        );
    }
}
