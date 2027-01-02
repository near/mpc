//! Types whose Borsh encoding is part of the P2P wire format.
//!
//! A discriminant, once assigned, is never reused or given to another variant. Retiring one is
//! only safe once no deployed node can still send it, which the handshake's
//! [`NetworkProtocolVersion`] check decides.

use crate::primitives::{
    ConnectedPeersInfo, IndexerHeightMessage, MpcMessage, MpcStartMessage, UniqueId,
};
use crate::protocol_version::NetworkProtocolVersion;
use borsh::{BorshDeserialize, BorshSerialize};
use derive_more::Display;
use mpc_attestation::{attestation::Attestation, connection_evidence::EvidenceError};
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types::KeyEventId;
use std::fmt::Debug;

#[derive(Debug, Clone, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Packet {
    Ping = 0,
    MpcMessage(MpcMessage) = 1,
    IndexerHeight(IndexerHeightMessage) = 2,
    ConnectedPeersInfo(ConnectedPeersInfo) = 3,
    RenewedAttestation(Box<Attestation>) = 4,
}

impl Packet {
    /// Lowest handshake version that can parse this packet.
    pub fn min_protocol_version(&self) -> NetworkProtocolVersion {
        match self {
            Packet::Ping | Packet::MpcMessage(_) | Packet::IndexerHeight(_) => {
                NetworkProtocolVersion::Dec2025
            }
            Packet::ConnectedPeersInfo(_) => NetworkProtocolVersion::Oct2026,
            Packet::RenewedAttestation(_) => NetworkProtocolVersion::Feb2027,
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
    Signature {
        id: CryptoHash,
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
    Signature { id: CryptoHash } = 2,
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
    Ckd { id: CryptoHash } = 2,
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
    Signature { id: CryptoHash } = 2,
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
        id: CryptoHash,
        paired_triple_id: UniqueId,
    } = 1,
}

impl From<VerifyForeignTxTaskId> for MpcTaskId {
    fn from(value: VerifyForeignTxTaskId) -> Self {
        MpcTaskId::VerifyForeignTxTaskId(value)
    }
}

/// Why a node rejected the evidence of its peer, as it tells that peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, BorshSerialize, BorshDeserialize)]
#[display(rename_all = "snake_case")]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum EvidenceFailure {
    Missing = 0,
    Malformed = 1,
    MockUnderDstack = 2,
    InvalidQuote = 3,
    PlatformOutOfDate = 4,
    WrongReportData = 5,
    CodeNotAllowed = 6,
    InvalidSignature = 7,
}

impl From<EvidenceError> for EvidenceFailure {
    fn from(error: EvidenceError) -> Self {
        match error {
            EvidenceError::MockUnderDstack => Self::MockUnderDstack,
            EvidenceError::InvalidQuote => Self::InvalidQuote,
            EvidenceError::PlatformOutOfDate => Self::PlatformOutOfDate,
            EvidenceError::WrongReportData => Self::WrongReportData,
            EvidenceError::CodeNotAllowed => Self::CodeNotAllowed,
            EvidenceError::InvalidSignature => Self::InvalidSignature,
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{
        CKDTaskId, EcdsaTaskId, EddsaTaskId, EvidenceFailure, MpcMessageKind, MpcTaskId, Packet,
        RobustEcdsaTaskId, VerifyForeignTxTaskId,
    };
    use crate::primitives::{
        ChannelId, ConnectedPeersInfo, IndexerHeightMessage, MpcMessage, MpcStartMessage,
        ParticipantId, UniqueId,
    };
    use borsh::BorshSerialize;
    use mpc_attestation::attestation::{Attestation, MockAttestation};
    use mpc_primitives::domain::DomainId;
    use mpc_primitives::{AttemptId, EpochId};
    use near_indexer_primitives::CryptoHash;
    use near_mpc_contract_interface::types::KeyEventId;
    use rstest::rstest;
    use std::collections::BTreeMap;
    use std::fmt::Debug;

    fn uid(counter: u32) -> UniqueId {
        UniqueId::new(ParticipantId::from_raw(0), 1, counter)
    }

    fn hash(byte: u8) -> CryptoHash {
        CryptoHash([byte; 32])
    }

    fn key_event() -> KeyEventId {
        KeyEventId::new(EpochId::new(1), DomainId(2), AttemptId(3))
    }

    /// Fixed inputs are chosen so that neighbouring fields encode to visibly distinct bytes.
    fn rows(values: &[impl BorshSerialize + Debug]) -> String {
        values
            .iter()
            .map(|value| {
                let hex = borsh::to_vec(value)
                    .unwrap()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("{value:?} => {hex}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every value that crosses the wire, with the bytes it encodes to. A changed byte is a
    /// breaking wire change; a new line is an append.
    #[test]
    fn wire_format__should_stay_stable() {
        let table = [
            rows(&[
                Packet::Ping,
                Packet::MpcMessage(MpcMessage {
                    channel_id: ChannelId(uid(1)),
                    kind: MpcMessageKind::Success,
                }),
                Packet::IndexerHeight(IndexerHeightMessage { height: 4 }),
                Packet::ConnectedPeersInfo(ConnectedPeersInfo {
                    peers: BTreeMap::from([
                        (ParticipantId::from_raw(5), 10),
                        (ParticipantId::from_raw(7), 20),
                    ]),
                }),
                Packet::RenewedAttestation(Attestation::Mock(MockAttestation::Valid).into()),
            ]),
            rows(&[
                MpcMessageKind::Start(MpcStartMessage {
                    task_id: EcdsaTaskId::ManyTriples {
                        start: uid(1),
                        count: 64,
                    }
                    .into(),
                    participants: vec![ParticipantId::from_raw(5)],
                }),
                MpcMessageKind::Computation(vec![vec![1, 2, 3]]),
                MpcMessageKind::Abort("err".to_owned()),
                MpcMessageKind::Success,
            ]),
            rows(&[
                EcdsaTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                EcdsaTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                EcdsaTaskId::ManyTriples {
                    start: uid(1),
                    count: 64,
                }
                .into(),
                EcdsaTaskId::Signature {
                    id: hash(1),
                    paired_triple_id: uid(2),
                }
                .into(),
                EddsaTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                EddsaTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                EddsaTaskId::Signature { id: hash(1) }.into(),
                CKDTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                CKDTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                CKDTaskId::Ckd { id: hash(1) }.into(),
                RobustEcdsaTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                RobustEcdsaTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                RobustEcdsaTaskId::Signature { id: hash(1) }.into(),
                MpcTaskId::from(VerifyForeignTxTaskId::VerifyForeignTx {
                    id: hash(1),
                    paired_triple_id: uid(2),
                }),
            ]),
            rows(&[
                Ok(()),
                Err(EvidenceFailure::Missing),
                Err(EvidenceFailure::Malformed),
                Err(EvidenceFailure::MockUnderDstack),
                Err(EvidenceFailure::InvalidQuote),
                Err(EvidenceFailure::PlatformOutOfDate),
                Err(EvidenceFailure::WrongReportData),
                Err(EvidenceFailure::CodeNotAllowed),
                Err(EvidenceFailure::InvalidSignature),
            ]),
        ]
        .join("\n\n");

        insta::assert_snapshot!(table);
    }

    #[rstest]
    #[case::ecdsa_presignature([0, 3])]
    #[case::ecdsa_signature_with_presignature([0, 4])]
    #[case::verify_foreign_tx_with_presignature([4, 0])]
    fn mpc_task_id__should_not_decode_retired_discriminant(#[case] retired_prefix: [u8; 2]) {
        // When
        let error = borsh::from_slice::<MpcTaskId>(&retired_prefix).unwrap_err();

        // Then
        assert_eq!(
            error.to_string(),
            format!("Unexpected variant tag: {}", retired_prefix[1])
        );
    }

    #[test]
    fn mpc_message_kind_debug__should_redact_computation_payload() {
        // given
        let secret_data = b"SECRET_SHARE_DATA_THAT_MUST_NOT_LEAK".to_vec();
        let kind = MpcMessageKind::Computation(vec![secret_data]);

        // when
        let debug_output = format!("{:?}", kind);

        // then
        assert!(
            !debug_output.contains("SECRET_SHARE_DATA"),
            "Debug output must not contain raw computation bytes, got: {}",
            debug_output
        );
        assert!(
            debug_output.contains("Computation"),
            "Debug output should identify the message kind, got: {}",
            debug_output
        );
        assert!(
            debug_output.contains("1 chunks"),
            "Debug output should show chunk count, got: {}",
            debug_output
        );
    }

    #[test]
    fn mpc_message_kind_debug__should_show_chunk_count_and_total_bytes() {
        // given
        let kind = MpcMessageKind::Computation(vec![vec![0u8; 100], vec![0u8; 200], vec![0u8; 50]]);

        // when
        let debug_output = format!("{:?}", kind);

        // then
        assert!(
            debug_output.contains("3 chunks"),
            "Debug output should show 3 chunks, got: {}",
            debug_output
        );
        assert!(
            debug_output.contains("350 bytes"),
            "Debug output should show 350 total bytes, got: {}",
            debug_output
        );
    }

    #[test]
    fn mpc_message_kind_debug__should_show_non_sensitive_variants_normally() {
        // given
        let start = MpcMessageKind::Start(MpcStartMessage {
            task_id: MpcTaskId::EcdsaTaskId(EcdsaTaskId::ManyTriples {
                start: UniqueId::new(ParticipantId::from_raw(0), 42, 0),
                count: 1,
            }),
            participants: vec![ParticipantId::from_raw(0)],
        });
        let abort = MpcMessageKind::Abort("some error".into());
        let success = MpcMessageKind::Success;

        // when
        let start_debug = format!("{:?}", start);
        let abort_debug = format!("{:?}", abort);
        let success_debug = format!("{:?}", success);

        // then
        assert!(start_debug.contains("Start"), "got: {}", start_debug);
        assert!(
            abort_debug.contains("some error"),
            "Abort debug should show the error string, got: {}",
            abort_debug
        );
        assert_eq!(success_debug, "Success");
    }
}
