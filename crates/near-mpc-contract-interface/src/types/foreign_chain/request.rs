use borsh::{BorshDeserialize, BorshSerialize};
use near_block_primitives::BlockHeight;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::{ExtractedValue, ForeignChainRpcRequest, Hash256, ReadRpcOutcome, YieldId};
use crate::types::primitives::DomainId;
use crate::types::{PublicKey, SignatureResponse};

// Pending requests are stored in the contract. We need to cap the size of a request.
pub const MAX_EXTRACTORS_PER_REQUEST: usize = 32;

#[derive(
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(borsh::BorshSchema)
)]
/// Serialized as a `u8` discriminant via `serde_repr` and `#[borsh(use_discriminant = true)]`.
/// The [`JsonSchema`](schemars::JsonSchema) impl below delegates to `u8` because schemars doesn't
/// understand `serde_repr`.
/// The schema and serialization need to be kept in sync so that our ABI snapshot test captures
/// breaking changes.
#[non_exhaustive]
#[repr(u8)]
#[borsh(use_discriminant = true)]
pub enum ForeignTxPayloadVersion {
    V1 = 1,
}

#[cfg(all(feature = "abi", not(target_arch = "wasm32")))]
impl schemars::JsonSchema for ForeignTxPayloadVersion {
    fn schema_name() -> String {
        u8::schema_name()
    }

    fn is_referenceable() -> bool {
        false
    }

    fn json_schema(generator: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        u8::json_schema(generator)
    }
}

#[derive(
    Debug,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct VerifyForeignTransactionRequestArgs {
    pub request: ForeignChainRpcRequest,
    pub domain_id: DomainId,
    pub payload_version: ForeignTxPayloadVersion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_payload_hash: Option<Hash256>,
}

#[derive(
    Debug,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct VerifyForeignTransactionRequest {
    pub request: ForeignChainRpcRequest,
    pub domain_id: DomainId,
    pub payload_version: ForeignTxPayloadVersion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_payload_hash: Option<Hash256>,
}

/// Arguments of `read_rpc` for a [`ForeignTxSignPayload::V2`](super::ForeignTxSignPayload::V2)
/// signature. Unlike [`VerifyForeignTransactionRequestArgs`], this type takes no expected payload
/// hash. The contract sets the [`YieldId`] and [`BlockHeight`] in the payload. The caller learns
/// them only from [`ReadRpcResponse`].
#[derive(
    Debug,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct ReadRpcRequestArgs {
    pub request: ForeignChainRpcRequest,
    /// Root public key of a foreign transaction domain.
    pub domain_public_key: PublicKey,
    /// One value per extractor, in extractor order.
    pub expected_values: Vec<ExtractedValue>,
}

/// Returns the sha256 of the Borsh encoded values, length prefix included. A slice and a
/// [`Vec`] have the same encoding.
pub fn hash_expected_values(values: &[ExtractedValue]) -> std::io::Result<Hash256> {
    let mut hasher = sha2::Sha256::new();
    borsh::BorshSerialize::serialize(values, &mut hasher)?;
    Ok(Hash256(hasher.finalize().into()))
}

#[derive(
    Debug,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct VerifyForeignTransactionResponse {
    pub payload_hash: Hash256,
    pub signature: SignatureResponse,
}

/// Response returned by `read_rpc` for [`ReadRpcRequestArgs`].
///
/// [`Self::payload_hash`] is the [`ForeignTxSignPayload::compute_msg_hash`](super::ForeignTxSignPayload::compute_msg_hash)
/// of the signed [`ForeignTxSignPayload::V2`](super::ForeignTxSignPayload::V2).
#[derive(
    Debug,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct ReadRpcResponse {
    pub payload_hash: Hash256,
    pub signature: SignatureResponse,
    pub request_block_height: BlockHeight,
    pub yield_id: YieldId,
    pub outcome: ReadRpcOutcome,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::types::{
        Ed25519PublicKey, EvmExtractedValue, EvmExtractor, EvmFinality, EvmRpcRequest, EvmTxId,
        K256AffinePoint, K256Scalar, K256Signature,
    };
    use rstest::rstest;
    use serde_json::json;
    use std::assert_matches;

    fn read_rpc_request_args() -> ReadRpcRequestArgs {
        ReadRpcRequestArgs {
            request: ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
                tx_id: EvmTxId([0xab; 32]),
                extractors: [EvmExtractor::BlockHash].into(),
                finality: EvmFinality::Finalized,
            }),
            domain_public_key: PublicKey::Ed25519(Ed25519PublicKey::from([0x07; 32])),
            expected_values: vec![ExtractedValue::EvmExtractedValue(
                EvmExtractedValue::BlockHash(Hash256([0xef; 32])),
            )],
        }
    }

    #[rstest]
    #[case::fixture_values(
        read_rpc_request_args().expected_values,
        "20e7d043a93640d3a5dc4d33cb2db60c1e60f81308c8a789e515517a7e334341"
    )]
    #[case::no_values(
        vec![],
        "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
    )]
    fn hash_expected_values__should_keep_its_value(
        #[case] values: Vec<ExtractedValue>,
        #[case] expected: &str,
    ) {
        // When
        let hash = hash_expected_values(&values).unwrap();

        // Then
        assert_eq!(hex::encode(hash.0), expected);
    }

    #[test]
    fn read_rpc_wire_types__should_keep_their_json_form() {
        // Given
        let args = read_rpc_request_args();
        let response = ReadRpcResponse {
            payload_hash: Hash256([0x11; 32]),
            signature: SignatureResponse::Secp256k1(K256Signature {
                big_r: K256AffinePoint {
                    affine_point: [0x22; 33],
                },
                s: K256Scalar { scalar: [0x33; 32] },
                recovery_id: 0,
            }),
            request_block_height: BlockHeight::new(1234),
            yield_id: YieldId([0xcd; 32]),
            outcome: ReadRpcOutcome::Negative {},
        };

        // When
        let json = json!({"request_args": args, "response": response});
        let parsed_args: ReadRpcRequestArgs =
            serde_json::from_value(json["request_args"].clone()).unwrap();
        let parsed_response: ReadRpcResponse =
            serde_json::from_value(json["response"].clone()).unwrap();

        // Then
        insta::assert_json_snapshot!(json);
        assert_eq!(parsed_args, args);
        assert_eq!(parsed_response, response);
    }

    #[rstest]
    #[case(ForeignTxPayloadVersion::V1, 1)]
    fn foreign_tx_payload_version__serializes_as_u8(
        #[case] version: ForeignTxPayloadVersion,
        #[case] expected: u8,
    ) {
        assert_eq!(
            serde_json::to_value(version).unwrap(),
            serde_json::json!(expected)
        );
        assert_eq!(borsh::to_vec(&version).unwrap(), vec![expected]);
    }

    #[rstest]
    #[case(1, ForeignTxPayloadVersion::V1)]
    fn foreign_tx_payload_version__deserializes_from_u8(
        #[case] input: u8,
        #[case] expected: ForeignTxPayloadVersion,
    ) {
        let json: ForeignTxPayloadVersion =
            serde_json::from_value(serde_json::json!(input)).unwrap();
        let borsh: ForeignTxPayloadVersion = borsh::from_slice(&[input]).unwrap();
        assert_eq!(json, expected);
        assert_eq!(borsh, expected);
    }

    #[rstest]
    #[case(0)]
    #[case(2)]
    fn foreign_tx_payload_version__rejects_unknown_version(#[case] input: u8) {
        serde_json::from_value::<ForeignTxPayloadVersion>(serde_json::json!(input)).unwrap_err();
        borsh::from_slice::<ForeignTxPayloadVersion>(&[input]).unwrap_err();
    }

    fn hex_bytes(len: usize) -> String {
        "bb".repeat(len)
    }

    fn verify_foreign_transaction_args_json(
        mut request: serde_json::Value,
        extractor: serde_json::Value,
        extractor_count: usize,
    ) -> serde_json::Value {
        let fields = request
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap();
        fields["extractors"] = vec![extractor; extractor_count].into();
        json!({
            "request": request,
            "domain_id": 0,
            "payload_version": 1,
        })
    }

    #[rstest]
    #[case::evm(
        json!({"Ethereum": {"tx_id": hex_bytes(32), "finality": "Finalized"}}),
        json!("BlockHash")
    )]
    #[case::svm(
        json!({"Solana": {"tx_id": hex_bytes(64), "finality": "Finalized"}}),
        json!({"AccountState": {"pubkey": hex_bytes(32)}})
    )]
    #[case::bitcoin(
        json!({"Bitcoin": {"tx_id": hex_bytes(32), "confirmations": 6}}),
        json!("BlockHash")
    )]
    #[case::starknet(
        json!({"Starknet": {"tx_id": hex_bytes(32), "finality": "AcceptedOnL1"}}),
        json!("BlockHash")
    )]
    #[case::ton(
        json!({
            "Ton": {
                "tx_id": hex_bytes(32),
                "account": {"workchain": 0, "hash": hex_bytes(32)},
                "finality": "MasterchainIncluded",
            }
        }),
        json!({"Log": {"message_index": 0}})
    )]
    #[case::aptos(
        json!({"Aptos": {"tx_id": hex_bytes(32), "finality": "Committed"}}),
        json!({"Event": {"event_index": 0}})
    )]
    #[case::sui(
        json!({"Sui": {"tx_id": hex_bytes(32), "finality": "Checkpointed"}}),
        json!({"Event": {"event_index": 0}})
    )]
    fn verify_foreign_transaction_request_args__should_bound_extractors_at_the_cap(
        #[case] request: serde_json::Value,
        #[case] extractor: serde_json::Value,
    ) {
        // Given
        let at_cap = verify_foreign_transaction_args_json(
            request.clone(),
            extractor.clone(),
            MAX_EXTRACTORS_PER_REQUEST,
        );
        let above_cap = verify_foreign_transaction_args_json(
            request,
            extractor,
            MAX_EXTRACTORS_PER_REQUEST + 1,
        );

        // When
        let accepted =
            serde_json::from_value::<VerifyForeignTransactionRequestArgs>(at_cap.clone()).unwrap();
        let rejected = serde_json::from_value::<VerifyForeignTransactionRequestArgs>(above_cap);

        // Then
        assert_eq!(
            serde_json::to_value(accepted.request).unwrap(),
            at_cap["request"]
        );
        assert_matches!(rejected, Err(_));
    }
}
