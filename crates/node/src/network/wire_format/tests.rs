use super::{
    CKDTaskId, EcdsaTaskId, EddsaTaskId, MpcMessageKind, MpcTaskId, Packet, RobustEcdsaTaskId,
    VerifyForeignTxTaskId,
};
use crate::primitives::{
    ChannelId, ConnectedPeersInfo, IndexerHeightMessage, MpcMessage, MpcStartMessage,
    ParticipantId, UniqueId,
};
use crate::protocol_version::NetworkProtocolVersion;
use borsh::BorshSerialize;
use mpc_primitives::domain::DomainId;
use mpc_primitives::{AttemptId, EpochId};
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types::{KeyEventId, ReadRpcOutcome};
use rstest::rstest;
use std::collections::{BTreeMap, HashSet};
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

/// A new outcome breaks this match and must also go into the array.
fn every_read_rpc_outcome() -> [ReadRpcOutcome; 3] {
    [
        ReadRpcOutcome::Verified {},
        ReadRpcOutcome::Negative {},
        ReadRpcOutcome::Inconclusive {},
    ]
    .map(|outcome| match outcome {
        ReadRpcOutcome::Verified {}
        | ReadRpcOutcome::Negative {}
        | ReadRpcOutcome::Inconclusive {} => outcome,
    })
}

fn read_rpc_task_id(outcome: ReadRpcOutcome) -> MpcTaskId {
    VerifyForeignTxTaskId::ReadRpc {
        id: hash(1),
        paired_triple_id: uid(2),
        outcome,
    }
    .into()
}

fn start(task_id: MpcTaskId) -> MpcMessageKind {
    MpcMessageKind::Start(MpcStartMessage {
        task_id,
        participants: vec![ParticipantId::from_raw(5)],
    })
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
            EcdsaTaskId::OnlinePresignSignature {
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
        rows(&every_read_rpc_outcome().map(read_rpc_task_id)),
    ]
    .join("\n\n");

    insta::assert_snapshot!(table);
}

#[rstest]
#[case::ecdsa_presignature([0, 3])]
#[case::ecdsa_signature([0, 4])]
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

#[rstest]
#[case::eddsa_signature_start(
    start(EddsaTaskId::Signature { id: hash(1) }.into()),
    NetworkProtocolVersion::Dec2025
)]
#[case::online_presign_signature_start(
    start(
        EcdsaTaskId::OnlinePresignSignature {
            id: hash(1),
            paired_triple_id: uid(2),
        }
        .into()
    ),
    NetworkProtocolVersion::Sep2026
)]
#[case::verify_foreign_tx_start(
    start(
        VerifyForeignTxTaskId::VerifyForeignTx {
            id: hash(1),
            paired_triple_id: uid(2),
        }
        .into()
    ),
    NetworkProtocolVersion::Oct2026
)]
#[case::read_rpc_start(
    start(read_rpc_task_id(ReadRpcOutcome::Negative {})),
    NetworkProtocolVersion::Dec2026
)]
#[case::computation(MpcMessageKind::Computation(vec![vec![1]]), NetworkProtocolVersion::Dec2025)]
#[case::abort(MpcMessageKind::Abort("err".to_owned()), NetworkProtocolVersion::Dec2025)]
#[case::success(MpcMessageKind::Success, NetworkProtocolVersion::Dec2025)]
fn min_protocol_version__should_follow_the_mpc_message_kind(
    #[case] kind: MpcMessageKind,
    #[case] expected: NetworkProtocolVersion,
) {
    // Given
    let packet = Packet::MpcMessage(MpcMessage {
        channel_id: ChannelId(uid(1)),
        kind,
    });

    // When
    let version = packet.min_protocol_version();

    // Then
    assert_eq!(version, expected);
}

#[test]
fn mpc_task_id__should_not_decode_an_unknown_read_rpc_outcome() {
    // Given
    let mut bytes = borsh::to_vec(&read_rpc_task_id(ReadRpcOutcome::Verified {})).unwrap();
    // The outcome is the last field and encodes as its tag alone.
    *bytes.last_mut().unwrap() = 3;

    // When
    let error = borsh::from_slice::<MpcTaskId>(&bytes).unwrap_err();

    // Then
    assert_eq!(error.to_string(), "Unexpected variant tag: 3");
}

#[test]
fn read_rpc_task_id__should_differ_per_outcome() {
    // Given
    let outcomes = every_read_rpc_outcome();

    // When
    let encodings: HashSet<Vec<u8>> = outcomes
        .into_iter()
        .map(|outcome| borsh::to_vec(&read_rpc_task_id(outcome)).unwrap())
        .collect();

    // Then
    assert_eq!(encodings.len(), outcomes.len());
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
