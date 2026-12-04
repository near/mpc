use borsh::{BorshDeserialize, BorshSerialize};
use near_block_primitives::BlockHeight;
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use sha2::Digest;

use super::{ExtractedValue, ForeignChainRpcRequest, ForeignTxPayloadVersion, Hash256};

/// Canonical payload for foreign-chain transaction verification signatures.
///
/// This enum is Borsh-serialized and SHA-256 hashed to produce the 32-byte
/// `msg_hash` that the MPC network signs. Callers select [`Self::V1`] with
/// [`VerifyForeignTransactionRequestArgs`](super::VerifyForeignTransactionRequestArgs) and
/// [`Self::V2`] with [`ReadRpcRequestArgs`](super::ReadRpcRequestArgs).
///
/// IMPORTANT: Never reorder existing enum variants or struct fields, as this
/// would change the Borsh encoding and break signature verification.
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
pub enum ForeignTxSignPayload {
    V1(ForeignTxSignPayloadV1),
    V2(ForeignTxSignPayloadV2),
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
pub struct ForeignTxSignPayloadV1 {
    pub request: ForeignChainRpcRequest,
    pub values: Vec<ExtractedValue>,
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
pub struct ForeignTxSignPayloadV2 {
    pub request: ForeignChainRpcRequest,
    /// See [`hash_expected_values`](super::hash_expected_values).
    pub expected_values_hash: Hash256,
    /// Height of the NEAR block that executed the `read_rpc` receipt.
    pub request_block_height: BlockHeight,
    pub yield_id: YieldId,
    pub outcome: ReadRpcOutcome,
}

#[derive(
    Debug,
    Clone,
    Copy,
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
pub enum ReadRpcOutcome {
    /// The extracted values equal the expected ones.
    Verified {},
    /// The transaction does not check out as requested. For example, it failed,
    /// was not found or has other values. A later request can get another
    /// outcome, because the transaction may still land.
    Negative {},
    /// The providers disagreed or too few of them replied. This says nothing
    /// about the transaction.
    Inconclusive {},
}

/// Identifies the yield created for one `read_rpc` call.
/// Because the contract picks the id, a signature over it answers only that call.
#[serde_as]
#[derive(
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
    derive_more::Into,
    derive_more::From,
    derive_more::AsRef,
)]
#[cfg_attr(
    all(feature = "abi", not(target_arch = "wasm32")),
    derive(schemars::JsonSchema, borsh::BorshSchema)
)]
pub struct YieldId(#[serde_as(as = "Hex")] pub [u8; 32]);

impl ForeignTxSignPayload {
    pub fn new(
        version: ForeignTxPayloadVersion,
        request: ForeignChainRpcRequest,
        values: Vec<ExtractedValue>,
    ) -> Self {
        match version {
            ForeignTxPayloadVersion::V1 => Self::V1(ForeignTxSignPayloadV1 { request, values }),
        }
    }

    pub fn compute_msg_hash(&self) -> std::io::Result<Hash256> {
        self.compute_msg_hash_with(|bytes| sha2::Sha256::digest(bytes).into())
    }

    /// Computes the message hash like [`Self::compute_msg_hash`] with a caller supplied SHA256
    /// function, such as a contract host function. Any other hash function produces a wrong hash.
    pub fn compute_msg_hash_with(
        &self,
        sha256: impl FnOnce(&[u8]) -> [u8; 32],
    ) -> std::io::Result<Hash256> {
        Ok(Hash256(sha256(&borsh::to_vec(self)?)))
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
