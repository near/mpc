use crate::indexer::participants::ContractState;
use crate::keyshare::permanent::StorageIdentifier;
use crate::keyshare::test_utils;
use crate::metrics;
use crate::p2p::testing::{NodeTestPorts, port_seed};
use crate::tests::{
    self, DEFAULT_MAX_PROTOCOL_WAIT_TIME, DEFAULT_MAX_SIGNATURE_WAIT_TIME, IntegrationTestSetup,
};
use crate::tracking::AutoAbortTask;
use mpc_primitives::EpochId;
use mpc_primitives::domain::{Curve, DomainId};
use near_mpc_contract_interface::types::{
    DomainConfig, DomainPurpose, Protocol, ReconstructionThreshold,
};
use near_time::Clock;
use rand::{SeedableRng, rngs::StdRng};
use rstest::rstest;
use serial_test::serial;

use super::DEFAULT_BLOCK_TIME;

fn infer_purpose_from_protocol(protocol: Protocol) -> DomainPurpose {
    match protocol {
        Protocol::ConfidentialKeyDerivation => DomainPurpose::CKD,
        Protocol::CaitSith | Protocol::Frost | Protocol::RobustEcdsa => DomainPurpose::Sign,
    }
}

// Test a simple resharing of one node joining a cluster of 4 nodes.
#[tokio::test]
#[test_log::test]
#[rstest]
#[case(0, Protocol::CaitSith, 3)]
#[case(1, Protocol::Frost, 3)]
#[case(2, Protocol::ConfidentialKeyDerivation, 3)]
// TODO(#1946): re-enable once it is no longer flaky
// #[case(3, Protocol::RobustEcdsa, 5)]
async fn test_key_resharing_simple(
    #[case] case: u16,
    #[case] protocol: Protocol,
    #[case] governance_threshold: usize,
) {
    let mut rng = StdRng::seed_from_u64(42);
    let num_participants: usize = governance_threshold + 1;
    const TXN_DELAY_BLOCKS: u64 = 1;
    let temp_dir = tempfile::tempdir().unwrap();
    let mut setup = IntegrationTestSetup::new(
        Clock::real(),
        temp_dir.path(),
        (0..num_participants)
            .map(|i| format!("test{}", i).parse().unwrap())
            .collect(),
        governance_threshold,
        TXN_DELAY_BLOCKS,
        port_seed::KEY_RESHARING_SIMPLE_TEST.with_case(case),
        DEFAULT_BLOCK_TIME,
        &mut rng,
    );

    // Initialize the contract with one fewer participant.
    let mut initial_participants = setup.participants.clone();
    initial_participants.participants.pop();

    let domain = DomainConfig {
        id: DomainId(0),
        protocol,
        reconstruction_threshold: ReconstructionThreshold::new(3),
        purpose: infer_purpose_from_protocol(protocol),
    };

    {
        let mut contract = setup.indexer.contract_mut().await;
        contract.initialize(initial_participants);
        contract.add_domains(vec![domain.clone()]);
    }

    let _runs = setup
        .configs
        .into_iter()
        .map(|config| AutoAbortTask::from(tokio::spawn(config.run())))
        .collect::<Vec<_>>();

    setup
        .indexer
        .wait_for_contract_state(
            |state| matches!(state, ContractState::Running(_)),
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("must not exceed timeout");

    // Sanity check.
    match Curve::from(domain.protocol) {
        Curve::Secp256k1 | Curve::Edwards25519 => {
            assert!(
                tests::request_signature_and_await_response(
                    &mut setup.indexer,
                    "user1",
                    &domain,
                    DEFAULT_MAX_SIGNATURE_WAIT_TIME,
                    &mut rng
                )
                .await
                .is_some()
            );
        }
        Curve::Bls12381 => {
            assert!(
                tests::request_ckd_and_await_response(
                    &mut setup.indexer,
                    "user1",
                    &domain,
                    DEFAULT_MAX_SIGNATURE_WAIT_TIME,
                    &mut rng
                )
                .await
                .is_some()
            );
        }
    }

    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(setup.participants);

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 1
                        && running.participants.participants.len() == num_participants
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    match Curve::from(domain.protocol) {
        Curve::Secp256k1 | Curve::Edwards25519 => {
            assert!(
                tests::request_signature_and_await_response(
                    &mut setup.indexer,
                    "user1",
                    &domain,
                    DEFAULT_MAX_SIGNATURE_WAIT_TIME,
                    &mut rng
                )
                .await
                .is_some()
            );
        }
        Curve::Bls12381 => {
            assert!(
                tests::request_ckd_and_await_response(
                    &mut setup.indexer,
                    "user1",
                    &domain,
                    DEFAULT_MAX_SIGNATURE_WAIT_TIME,
                    &mut rng
                )
                .await
                .is_some()
            );
        }
    }
}

// Test two nodes joining and two old nodes leaving.
#[tokio::test]
#[test_log::test]
async fn test_key_resharing_multistage() {
    let mut rng = StdRng::seed_from_u64(42);
    const NUM_PARTICIPANTS: usize = 6;
    const GOVERNANCE_THRESHOLD: usize = 4;
    const TXN_DELAY_BLOCKS: u64 = 1;
    let temp_dir = tempfile::tempdir().unwrap();
    let mut setup = IntegrationTestSetup::new(
        Clock::real(),
        temp_dir.path(),
        (0..NUM_PARTICIPANTS)
            .map(|i| format!("test{}", i).parse().unwrap())
            .collect(),
        GOVERNANCE_THRESHOLD,
        TXN_DELAY_BLOCKS,
        port_seed::KEY_RESHARING_MULTISTAGE_TEST,
        std::time::Duration::from_millis(600),
        &mut rng,
    );

    // Initialize the contract with two fewer participants.
    let mut participants_1 = setup.participants.clone();
    participants_1.participants.pop();
    participants_1.participants.pop();
    participants_1.threshold = 3;

    let domain = DomainConfig {
        id: DomainId(0),
        protocol: Protocol::CaitSith,
        reconstruction_threshold: ReconstructionThreshold::new(3),
        purpose: DomainPurpose::Sign,
    };

    {
        let mut contract = setup.indexer.contract_mut().await;
        contract.initialize(participants_1);
        contract.add_domains(vec![domain.clone()]);
    }

    let _runs = setup
        .configs
        .into_iter()
        .map(|config| AutoAbortTask::from(tokio::spawn(config.run())))
        .collect::<Vec<_>>();

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 0
                        && running.participants.participants.len() == NUM_PARTICIPANTS - 2
                        && running.keyset.domains.len() == 1
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    // Sanity check.
    assert!(
        tests::request_signature_and_await_response(
            &mut setup.indexer,
            "user0",
            &domain,
            DEFAULT_MAX_SIGNATURE_WAIT_TIME,
            &mut rng
        )
        .await
        .is_some()
    );

    // Have the fifth node join.
    let mut participants_2 = setup.participants.clone();
    participants_2.participants.pop();
    participants_2.threshold = 3;
    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(participants_2);

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 1
                        && running.participants.participants.len() == NUM_PARTICIPANTS - 1
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    assert!(
        tests::request_signature_and_await_response(
            &mut setup.indexer,
            "user1",
            &domain,
            DEFAULT_MAX_SIGNATURE_WAIT_TIME,
            &mut rng
        )
        .await
        .is_some()
    );

    // Have the sixth node join.
    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(setup.participants.clone());

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 2
                        && running.participants.participants.len() == NUM_PARTICIPANTS
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    assert!(
        tests::request_signature_and_await_response(
            &mut setup.indexer,
            "user2",
            &domain,
            DEFAULT_MAX_SIGNATURE_WAIT_TIME,
            &mut rng
        )
        .await
        .is_some()
    );

    // Have the first node quit.
    let mut participants_3 = setup.participants.clone();
    participants_3.participants.remove(0);
    participants_3.threshold = 3;
    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(participants_3);

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 3
                        && running.participants.participants.len() == NUM_PARTICIPANTS - 1
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    assert!(
        tests::request_signature_and_await_response(
            &mut setup.indexer,
            "user1",
            &domain,
            DEFAULT_MAX_SIGNATURE_WAIT_TIME,
            &mut rng
        )
        .await
        .is_some()
    );

    // Have the second node quit.
    let mut participants_4 = setup.participants.clone();
    participants_4.participants.remove(0);
    participants_4.participants.remove(0);
    participants_4.threshold = 3;
    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(participants_4);

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => {
                    running.keyset.epoch_id.get() == 4
                        && running.participants.participants.len() == NUM_PARTICIPANTS - 2
                }
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Timeout waiting for resharing to complete");

    assert!(
        tests::request_signature_and_await_response(
            &mut setup.indexer,
            "user1",
            &domain,
            DEFAULT_MAX_SIGNATURE_WAIT_TIME,
            &mut rng
        )
        .await
        .is_some()
    );

    // The remaining nodes hold only the keyshares of the current and the previous epoch.
    let expected =
        [3, 4].map(|epoch_id| StorageIdentifier::new(EpochId::new(epoch_id), 1).to_string());
    let deadline = tokio::time::Instant::now() + DEFAULT_MAX_PROTOCOL_WAIT_TIME;
    for node in 2..NUM_PARTICIPANTS {
        let home_dir = temp_dir.path().join(node.to_string());
        while test_utils::list_permanent_key_files(&home_dir) != expected
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            test_utils::list_permanent_key_files(&home_dir),
            expected,
            "node {node}"
        );
    }
}

/// Test that signatures during resharing
/// are also processed.
#[serial] // this test relies on metrics for timing
#[tokio::test]
#[test_log::test]
async fn test_signature_requests_in_resharing_are_processed() {
    let mut rng = StdRng::seed_from_u64(42);
    const NUM_PARTICIPANTS: usize = 5;
    const GOVERNANCE_THRESHOLD: usize = 3;
    const TXN_DELAY_BLOCKS: u64 = 1;
    let temp_dir = tempfile::tempdir().unwrap();
    let mut setup = IntegrationTestSetup::new(
        Clock::real(),
        temp_dir.path(),
        (0..NUM_PARTICIPANTS)
            .map(|i| format!("test{}", i).parse().unwrap())
            .collect(),
        GOVERNANCE_THRESHOLD,
        TXN_DELAY_BLOCKS,
        port_seed::KEY_RESHARING_SIGNATURE_BUFFERING_TEST,
        DEFAULT_BLOCK_TIME,
        &mut rng,
    );

    // Initialize the contract with one fewer participant.
    let mut initial_participants = setup.participants.clone();
    initial_participants.participants.pop();

    let domain = DomainConfig {
        id: DomainId(0),
        protocol: Protocol::CaitSith,
        reconstruction_threshold: ReconstructionThreshold::new(3),
        purpose: DomainPurpose::Sign,
    };

    {
        let mut contract = setup.indexer.contract_mut().await;
        contract.initialize(initial_participants);
        contract.add_domains(vec![domain.clone()]);
    }

    let _runs = setup
        .configs
        .into_iter()
        .map(|config| AutoAbortTask::from(tokio::spawn(config.run())))
        .collect::<Vec<_>>();

    setup
        .indexer
        .wait_for_contract_state(
            |state| matches!(state, ContractState::Running(_)),
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Protocol state must change within timeout period.");

    tests::request_signature_and_await_response(
        &mut setup.indexer,
        "user0",
        &domain,
        DEFAULT_MAX_SIGNATURE_WAIT_TIME,
        &mut rng,
    )
    .await
    .expect("Timed out generating the first signature");

    // Disable a node to make resharing stall.
    let disabled = setup.indexer.disable(0.into()).await;

    setup
        .indexer
        .contract_mut()
        .await
        .start_resharing(setup.participants);

    // Give nodes some time to transition into resharing state.
    for i in 0..20 {
        // We're running with [serial] so querying metrics should be OK.
        if let Ok(metric) =
            metrics::MPC_CURRENT_JOB_STATE.get_metric_with_label_values(&["Resharing"])
            && metric.get() == NUM_PARTICIPANTS as i64 - 1
        {
            break;
        }
        if i == 19 {
            panic!("Timeout waiting for resharing to start");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }

    // Send a request for signature.
    tests::request_signature_and_await_response(
        &mut setup.indexer,
        "user1",
        &domain,
        DEFAULT_MAX_SIGNATURE_WAIT_TIME,
        &mut rng,
    )
    .await
    .expect("Signature requests during resharing are processed.");

    // Re-enable the node.
    drop(disabled);

    setup
        .indexer
        .wait_for_contract_state(
            |state| match state {
                ContractState::Running(running) => running.resharing_state.is_none(),
                _ => false,
            },
            DEFAULT_MAX_PROTOCOL_WAIT_TIME,
        )
        .await
        .expect("Protocol state must change within timeout period.");

    // Send a request for signature.
    tests::request_signature_and_await_response(
        &mut setup.indexer,
        "user1",
        &domain,
        DEFAULT_MAX_SIGNATURE_WAIT_TIME,
        &mut rng,
    )
    .await
    .expect("Signature request in running should be processed.");

    assert_eq!(metrics::MPC_CURRENT_EPOCH_ID.get(), 1);
}
