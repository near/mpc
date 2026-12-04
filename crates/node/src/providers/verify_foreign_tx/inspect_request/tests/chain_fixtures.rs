use near_mpc_contract_interface::types as dtos;

pub(crate) fn evm_request(
    chain: fn(dtos::EvmRpcRequest) -> dtos::ForeignChainRpcRequest,
) -> dtos::ForeignChainRpcRequest {
    chain(dtos::EvmRpcRequest {
        tx_id: dtos::EvmTxId([0xab; 32]),
        extractors: [
            dtos::EvmExtractor::BlockHash,
            dtos::EvmExtractor::Log { log_index: 1 },
        ]
        .into(),
        finality: dtos::EvmFinality::Finalized,
    })
}

pub(crate) fn evm_values() -> Vec<dtos::ExtractedValue> {
    vec![
        evm_block_hash(),
        dtos::ExtractedValue::EvmExtractedValue(dtos::EvmExtractedValue::Log(dtos::EvmLog {
            removed: false,
            log_index: 1,
            transaction_index: 2,
            transaction_hash: dtos::Hash256([0xab; 32]),
            block_hash: dtos::Hash256([0xef; 32]),
            block_number: 3,
            address: dtos::Hash160([0x04; 20]),
            data: "0x1234".to_string(),
            topics: vec![dtos::Hash256([0x05; 32])],
        })),
    ]
}

pub(crate) fn evm_block_hash() -> dtos::ExtractedValue {
    dtos::ExtractedValue::EvmExtractedValue(dtos::EvmExtractedValue::BlockHash(dtos::Hash256(
        [0xef; 32],
    )))
}

pub(crate) fn starknet_request() -> dtos::ForeignChainRpcRequest {
    dtos::ForeignChainRpcRequest::Starknet(dtos::StarknetRpcRequest {
        tx_id: dtos::StarknetTxId(dtos::StarknetFelt([0x07; 32])),
        finality: dtos::StarknetFinality::AcceptedOnL1,
        extractors: [
            dtos::StarknetExtractor::BlockHash,
            dtos::StarknetExtractor::Log { log_index: 0 },
        ]
        .into(),
    })
}

pub(crate) fn starknet_values() -> Vec<dtos::ExtractedValue> {
    vec![
        starknet_block_hash(),
        dtos::ExtractedValue::StarknetExtractedValue(dtos::StarknetExtractedValue::Log(
            dtos::StarknetLog {
                block_hash: dtos::StarknetFelt([0x08; 32]),
                block_number: 9,
                data: vec![dtos::StarknetFelt([0x0a; 32])],
                from_address: dtos::StarknetFelt([0x0b; 32]),
                keys: vec![dtos::StarknetFelt([0x0c; 32])],
            },
        )),
    ]
}

pub(crate) fn starknet_block_hash() -> dtos::ExtractedValue {
    dtos::ExtractedValue::StarknetExtractedValue(dtos::StarknetExtractedValue::BlockHash(
        dtos::StarknetFelt([0x08; 32]),
    ))
}

pub(crate) fn aptos_request() -> dtos::ForeignChainRpcRequest {
    dtos::ForeignChainRpcRequest::Aptos(dtos::AptosRpcRequest {
        tx_id: dtos::AptosTxId([0xcc; 32]),
        finality: dtos::AptosFinality::Committed,
        extractors: [dtos::AptosExtractor::Event { event_index: 0 }].into(),
    })
}

pub(crate) fn aptos_values() -> Vec<dtos::ExtractedValue> {
    vec![dtos::ExtractedValue::AptosExtractedValue(
        dtos::AptosExtractedValue::Event(dtos::AptosEvent {
            account_address: dtos::AptosAddress([0x00; 32]),
            sequence_number: 0,
            type_tag: "0xdeadbeef::omni_bridge::InitTransfer".to_string(),
            data: "{\"amount\":\"100\"}".to_string(),
        }),
    )]
}

pub(crate) fn sui_request() -> dtos::ForeignChainRpcRequest {
    dtos::ForeignChainRpcRequest::Sui(dtos::SuiRpcRequest {
        tx_id: dtos::SuiTxId([0xdd; 32]),
        finality: dtos::SuiFinality::Checkpointed,
        extractors: [dtos::SuiExtractor::Event { event_index: 0 }].into(),
    })
}

pub(crate) fn sui_values() -> Vec<dtos::ExtractedValue> {
    vec![dtos::ExtractedValue::SuiExtractedValue(
        dtos::SuiExtractedValue::Event(dtos::SuiEvent {
            package_id: dtos::SuiAddress([0x11; 32]),
            transaction_module: "omni_bridge".to_string(),
            sender: dtos::SuiAddress([0x22; 32]),
            type_tag: format!("0x{}::omni_bridge::InitTransfer", "11".repeat(32)),
            bcs: vec![0xde, 0xad, 0xbe, 0xef],
        }),
    )]
}

pub(crate) fn svm_request(
    chain: fn(dtos::SvmRpcRequest) -> dtos::ForeignChainRpcRequest,
) -> dtos::ForeignChainRpcRequest {
    chain(dtos::SvmRpcRequest {
        tx_id: dtos::SvmTxId([0x11; 64]),
        finality: dtos::SvmFinality::Finalized,
        extractors: [
            dtos::SvmExtractor::InnerInstruction {
                instruction_index: 2,
                inner_instruction_index: 0,
            },
            dtos::SvmExtractor::AccountState {
                pubkey: dtos::SvmAddress([0x22; 32]),
            },
        ]
        .into(),
    })
}

pub(crate) fn svm_values() -> Vec<dtos::ExtractedValue> {
    vec![
        dtos::ExtractedValue::SvmExtractedValue(dtos::SvmExtractedValue::InnerInstruction(
            dtos::SvmInnerInstruction {
                program_id: dtos::SvmAddress([0x33; 32]),
                accounts: vec![dtos::SvmAddress([0x44; 32])],
                data: vec![0xde, 0xad],
            },
        )),
        dtos::ExtractedValue::SvmExtractedValue(dtos::SvmExtractedValue::AccountState(
            dtos::SvmAccount {
                owner: dtos::SvmAddress([0x66; 32]),
                data: vec![0xca, 0xfe],
            },
        )),
    ]
}

pub(crate) fn ton_request() -> dtos::ForeignChainRpcRequest {
    dtos::ForeignChainRpcRequest::Ton(dtos::TonRpcRequest {
        tx_id: dtos::TonTxId([0x99; 32]),
        account: dtos::TonAddress {
            workchain: 0,
            hash: dtos::Hash256([0xaa; 32]),
        },
        finality: dtos::TonFinality::MasterchainIncluded,
        extractors: [dtos::TonExtractor::Log { message_index: 0 }].into(),
    })
}
