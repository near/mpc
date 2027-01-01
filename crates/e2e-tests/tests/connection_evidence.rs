#![expect(non_snake_case)]

use crate::common;

use e2e_tests::{CLUSTER_WAIT_TIMEOUT, MpcCluster, metrics};
use near_mpc_contract_interface::types::{Config, Update};
use rand::{SeedableRng, rngs::StdRng};

/// Signing takes both nodes, so it shows that they stay connected.
#[tokio::test]
async fn evidence_exchange__should_report_a_node_with_invalid_evidence() {
    // Given
    let mut rng = StdRng::seed_from_u64(0);
    let (mut cluster, running) =
        common::must_setup_cluster(common::CONNECTION_EVIDENCE_PORT_SEED, |c| {
            c.num_nodes = 2;
            c.threshold = 2;
        })
        .await;

    // When
    must_restart_with_invalid_evidence(&mut cluster, 1);

    // Then
    for (node, evidence, peer) in [(0, "peer", 1), (1, "own", 0)] {
        let rejections = format!(
            r#"{}{{evidence="{evidence}",peer_participant_id="{peer}",result="code_not_allowed"}}"#,
            metrics::P2P_EVIDENCE_CHECKS
        );
        common::wait_metric_on_nodes(
            &cluster,
            &[node],
            &rejections,
            |count| count >= 1,
            CLUSTER_WAIT_TIMEOUT,
        )
        .await
        .expect("the evidence of node 1 should be reported");
    }
    common::send_sign_request(&cluster, &running, &mut rng, cluster.default_user_account())
        .await
        .expect("signing should work with a node whose evidence is invalid");
}

/// Signing takes two of the three nodes.
#[tokio::test]
async fn evidence_exchange__should_cut_off_a_node_with_invalid_evidence_once_enforced() {
    // Given
    let mut rng = StdRng::seed_from_u64(0);
    let (mut cluster, running) =
        common::must_setup_cluster(common::ENFORCED_CONNECTION_EVIDENCE_PORT_SEED, |_| {}).await;
    must_restart_with_invalid_evidence(&mut cluster, 2);
    wait_for_connected_nodes(&cluster, [3, 3, 3]).await;
    let config = cluster
        .contract_handle(cluster.default_user_account())
        .config()
        .await
        .expect("the contract should return its config")
        .value;

    // When
    cluster
        .vote_and_submit_contract_update(Update::Config(Config {
            enforce_attested_connections: true,
            ..config
        }))
        .await
        .expect("the vote should turn on enforcement");

    // Then
    wait_for_connected_nodes(&cluster, [2, 2, 1]).await;
    common::wait_metric_on_nodes(
        &cluster,
        &[0, 1, 2],
        metrics::ATTESTED_CONNECTIONS_ENFORCED,
        |enforced| enforced == 1,
        CLUSTER_WAIT_TIMEOUT,
    )
    .await
    .expect("every node should export that it enforces");
    common::send_sign_request(&cluster, &running, &mut rng, cluster.default_user_account())
        .await
        .expect("signing should work without the node that was cut off");
}

fn must_restart_with_invalid_evidence(cluster: &mut MpcCluster, node: usize) {
    cluster.kill_nodes(&[node]).expect("the node should stop");
    cluster
        .invalidate_evidence(&[node])
        .expect("the node should be stopped");
    cluster.start_nodes(&[node]).expect("the node should start");
}

/// Waits until each node is connected to as many nodes as expected, itself included.
async fn wait_for_connected_nodes(cluster: &MpcCluster, expected: [i64; 3]) {
    for (node, expected) in expected.into_iter().enumerate() {
        common::wait_metric_on_nodes(
            cluster,
            &[node],
            metrics::NETWORK_LIVE_CONNECTIONS,
            |connected| connected == expected,
            CLUSTER_WAIT_TIMEOUT,
        )
        .await
        .expect("the node should be connected to as many nodes as expected");
    }
}
