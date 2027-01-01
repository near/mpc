use crate::common;

use e2e_tests::{CLUSTER_WAIT_TIMEOUT, metrics};
use rand::{SeedableRng, rngs::StdRng};

/// Signing takes both nodes, so it shows that they stay connected.
#[tokio::test]
#[expect(non_snake_case)]
async fn evidence_exchange__should_report_a_node_with_invalid_evidence() {
    // Given
    let mut rng = StdRng::seed_from_u64(0);
    let (mut cluster, running) =
        common::must_setup_cluster(common::CONNECTION_EVIDENCE_PORT_SEED, |c| {
            c.num_nodes = 2;
            c.threshold = 2;
        })
        .await;
    cluster.kill_nodes(&[1]).expect("node 1 should stop");
    cluster
        .invalidate_evidence(&[1])
        .expect("node 1 should be stopped");

    // When
    cluster.start_nodes(&[1]).expect("node 1 should start");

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
