use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::{ExtractedValue, ForeignChainRpcRequest, ForeignTxPayloadVersion, Hash256};

/// Canonical payload for foreign-chain transaction verification signatures.
///
/// This enum is Borsh-serialized and SHA-256 hashed to produce the 32-byte
/// `msg_hash` that the MPC network signs. Callers select the payload version
/// via [`VerifyForeignTransactionRequestArgs::payload_version`](super::VerifyForeignTransactionRequestArgs::payload_version).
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
