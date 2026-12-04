//! Types whose Borsh encoding is part of the P2P wire format.
//!
//! A discriminant, once assigned, is never reused or given to another variant. Retiring one is
//! only safe once no deployed node can still send it, which the handshake's
//! [`NetworkProtocolVersion`] check decides.

use crate::primitives::{
    ConnectedPeersInfo, IndexerHeightMessage, MpcMessage, MpcStartMessage, UniqueId,
};
use crate::protocol_version::NetworkProtocolVersion;
use crate::types::{CKDId, SignatureId, VerifyForeignTxId};
use borsh::{BorshDeserialize, BorshSerialize};
use near_mpc_contract_interface::types::{KeyEventId, ReadRpcOutcome};
use std::fmt::Debug;

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Packet {
    Ping = 0,
    MpcMessage(MpcMessage) = 1,
    IndexerHeight(IndexerHeightMessage) = 2,
    ConnectedPeersInfo(ConnectedPeersInfo) = 3,
}

impl Packet {
    /// Lowest handshake version a peer must negotiate to receive this packet.
    pub fn min_protocol_version(&self) -> NetworkProtocolVersion {
        match self {
            Packet::MpcMessage(message) => message.kind.min_protocol_version(),
            Packet::Ping | Packet::IndexerHeight(_) => NetworkProtocolVersion::Dec2025,
            Packet::ConnectedPeersInfo(_) => NetworkProtocolVersion::Oct2026,
        }
    }
}

#[derive(Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum MpcMessageKind {
    Start(MpcStartMessage) = 0,
    Computation(Vec<Vec<u8>>) = 1,
    Abort(String) = 2,
    Success = 3,
}

impl MpcMessageKind {
    pub fn variant_name(&self) -> &'static str {
        match self {
            MpcMessageKind::Start(_) => "Start",
            MpcMessageKind::Computation(_) => "Computation",
            MpcMessageKind::Abort(_) => "Abort",
            MpcMessageKind::Success => "Success",
        }
    }

    /// Only [`Self::Start`] carries a task id. Every version parses the other kinds.
    pub fn min_protocol_version(&self) -> NetworkProtocolVersion {
        match self {
            MpcMessageKind::Start(start) => start.task_id.min_protocol_version(),
            MpcMessageKind::Computation(_) | MpcMessageKind::Abort(_) | MpcMessageKind::Success => {
                NetworkProtocolVersion::Dec2025
            }
        }
    }
}

/// Redacts the raw bytes in Computation messages.
/// These bytes contain serialized protocol round data (commitments, encrypted shares, proofs)
/// which must not be leaked to logs.
impl Debug for MpcMessageKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MpcMessageKind::Start(msg) => f.debug_tuple("Start").field(msg).finish(),
            MpcMessageKind::Computation(chunks) => f
                .debug_tuple("Computation")
                .field(&format_args!(
                    "[{} chunks, {} bytes]",
                    chunks.len(),
                    chunks.iter().map(|c| c.len()).sum::<usize>()
                ))
                .finish(),
            MpcMessageKind::Abort(err) => f.debug_tuple("Abort").field(err).finish(),
            MpcMessageKind::Success => write!(f, "Success"),
        }
    }
}

#[expect(
    clippy::enum_variant_names,
    reason = "each variant is named after the task id type it wraps"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum MpcTaskId {
    EcdsaTaskId(EcdsaTaskId) = 0,
    EddsaTaskId(EddsaTaskId) = 1,
    CKDTaskId(CKDTaskId) = 2,
    RobustEcdsaTaskId(RobustEcdsaTaskId) = 3,
    VerifyForeignTxTaskId(VerifyForeignTxTaskId) = 4,
}

impl MpcTaskId {
    /// Lowest handshake version a peer must negotiate to receive [`MpcMessageKind::Start`] for
    /// this task.
    pub fn min_protocol_version(&self) -> NetworkProtocolVersion {
        match self {
            MpcTaskId::EcdsaTaskId(
                EcdsaTaskId::KeyGeneration { .. }
                | EcdsaTaskId::KeyResharing { .. }
                | EcdsaTaskId::ManyTriples { .. },
            )
            | MpcTaskId::EddsaTaskId(
                EddsaTaskId::KeyGeneration { .. }
                | EddsaTaskId::KeyResharing { .. }
                | EddsaTaskId::Signature { .. },
            )
            | MpcTaskId::CKDTaskId(
                CKDTaskId::KeyGeneration { .. }
                | CKDTaskId::KeyResharing { .. }
                | CKDTaskId::Ckd { .. },
            )
            | MpcTaskId::RobustEcdsaTaskId(
                RobustEcdsaTaskId::KeyGeneration { .. }
                | RobustEcdsaTaskId::KeyResharing { .. }
                | RobustEcdsaTaskId::Signature { .. },
            ) => NetworkProtocolVersion::Dec2025,
            MpcTaskId::EcdsaTaskId(EcdsaTaskId::OnlinePresignSignature { .. }) => {
                NetworkProtocolVersion::Sep2026
            }
            MpcTaskId::VerifyForeignTxTaskId(VerifyForeignTxTaskId::VerifyForeignTx { .. }) => {
                NetworkProtocolVersion::Oct2026
            }
            MpcTaskId::VerifyForeignTxTaskId(VerifyForeignTxTaskId::ReadRpc { .. }) => {
                NetworkProtocolVersion::Dec2026
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum EcdsaTaskId {
    KeyGeneration {
        key_event: KeyEventId,
    } = 0,
    KeyResharing {
        key_event: KeyEventId,
    } = 1,
    ManyTriples {
        start: UniqueId,
        count: u32,
    } = 2,
    // Discriminants 3 and 4 are retired and must not be reused.
    OnlinePresignSignature {
        id: SignatureId,
        paired_triple_id: UniqueId,
    } = 5,
}

impl From<EcdsaTaskId> for MpcTaskId {
    fn from(val: EcdsaTaskId) -> Self {
        MpcTaskId::EcdsaTaskId(val)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum EddsaTaskId {
    KeyGeneration { key_event: KeyEventId } = 0,
    KeyResharing { key_event: KeyEventId } = 1,
    Signature { id: SignatureId } = 2,
}

impl From<EddsaTaskId> for MpcTaskId {
    fn from(val: EddsaTaskId) -> Self {
        MpcTaskId::EddsaTaskId(val)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum CKDTaskId {
    KeyGeneration { key_event: KeyEventId } = 0,
    KeyResharing { key_event: KeyEventId } = 1,
    Ckd { id: CKDId } = 2,
}

impl From<CKDTaskId> for MpcTaskId {
    fn from(value: CKDTaskId) -> Self {
        MpcTaskId::CKDTaskId(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum RobustEcdsaTaskId {
    KeyGeneration { key_event: KeyEventId } = 0,
    KeyResharing { key_event: KeyEventId } = 1,
    Signature { id: SignatureId } = 2,
}

impl From<RobustEcdsaTaskId> for MpcTaskId {
    fn from(val: RobustEcdsaTaskId) -> Self {
        MpcTaskId::RobustEcdsaTaskId(val)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum VerifyForeignTxTaskId {
    // Discriminant 0 is retired and must not be reused.
    VerifyForeignTx {
        id: VerifyForeignTxId,
        paired_triple_id: UniqueId,
    } = 1,
    ReadRpc {
        id: VerifyForeignTxId,
        paired_triple_id: UniqueId,
        outcome: ReadRpcOutcome,
    } = 2,
}

impl From<VerifyForeignTxTaskId> for MpcTaskId {
    fn from(value: VerifyForeignTxTaskId) -> Self {
        MpcTaskId::VerifyForeignTxTaskId(value)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
