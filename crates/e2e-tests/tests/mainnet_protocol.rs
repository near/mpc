use crate::common::{self, MAINNET_PROTOCOL_PORT_SEED};

use near_mpc_contract_interface::types::DomainPurpose;
use rand::{SeedableRng, rngs::StdRng};

#[tokio::test]
#[expect(non_snake_case)]
#[ignore = "pinned to mainnet's protocol; runs in the Mainnet protocol compatibility CI job"]
async fn mpc_cluster__should_serve_requests_at_mainnet_protocol_version() {
    // Given
    let (cluster, running) = common::must_setup_cluster(MAINNET_PROTOCOL_PORT_SEED, |c| {
        c.sandbox_protocol_version = Some(test_utils::MAINNET_PROTOCOL_VERSION);
    })
    .await;
    assert!(!running.domains.domains.is_empty(), "no domains found");
    let mut rng = StdRng::seed_from_u64(0);

    for domain in &running.domains.domains {
        // When
        let outcome = match domain.purpose {
            DomainPurpose::Sign => cluster
                .send_sign_request(
                    domain.id,
                    common::must_get_payload_for_domain(domain, &mut rng),
                    cluster.default_user_account(),
                )
                .await
                .expect("sign request transaction failed"),
            DomainPurpose::CKD => cluster
                .send_ckd_request(
                    domain.id,
                    common::generate_ckd_app_public_key(&mut rng),
                    cluster.default_user_account(),
                )
                .await
                .expect("ckd request transaction failed"),
            _ => continue,
        };

        // Then
        assert!(
            outcome.is_success(),
            "request for domain {:?} failed: {:?}",
            domain.id,
            outcome.failure_message()
        );
    }
    let protocol_version = cluster
        .blockchain
        .protocol_version()
        .await
        .expect("failed to query sandbox protocol version");
    assert_eq!(protocol_version, test_utils::MAINNET_PROTOCOL_VERSION);
}
