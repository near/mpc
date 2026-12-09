#![allow(clippy::indexing_slicing, clippy::missing_panics_doc)]

use frost_core::Field;
use rand::RngCore;
use rand_core::SeedableRng;

mod bench_utils;
use bench_utils::TriplePair;

use threshold_signatures::{
    MaxMalicious, ReconstructionThreshold,
    ecdsa::{self, ot_based_ecdsa, robust_ecdsa},
    errors::InitializationError,
    participants::Participant,
    protocol::Protocol,
    test_utils::{self, BenchConfig, LatencyModel, MockCryptoRng, SimulationMetrics},
};

fn main() {
    let config = BenchConfig::from_env();
    let threshold = ReconstructionThreshold::from(config.threshold);
    let max_malicious = MaxMalicious::from(config.threshold - 1);

    println!("Protocol simulation: ECDSA (Cait-Sith vs RobustEcdsa)");
    println!(
        "Participants: {}, threshold: {}, latency: {}ms, samples: {}",
        config.num_participants,
        config.threshold,
        config.latency_ms(),
        config.samples
    );
    println!();

    let mut setup_rng = MockCryptoRng::seed_from_u64(42);
    let participants =
        test_utils::generate_participants_with_random_ids(config.num_participants, &mut setup_rng);
    let coordinator = participants[0];

    eprint!("Setting up (keygen)...");
    let key_packages: Vec<(Participant, ecdsa::KeygenOutput)> =
        test_utils::run_keygen(&participants, config.threshold, &mut setup_rng);
    let pk = key_packages[0].1.public_key;
    eprintln!(" done");

    config.warmup(&|| {
        let mut rng = MockCryptoRng::seed_from_u64(66);
        robust_run_sign(
            &participants,
            &key_packages,
            max_malicious,
            coordinator,
            pk,
            &config.latency,
            &mut rng,
        );
    });

    bench_cait_sith(
        &participants,
        &key_packages,
        threshold,
        coordinator,
        pk,
        &config,
    );
    bench_robust_ecdsa(
        &participants,
        &key_packages,
        max_malicious,
        coordinator,
        pk,
        &config,
    );
}

fn bench_cait_sith(
    participants: &[Participant],
    key_packages: &[(Participant, ecdsa::KeygenOutput)],
    threshold: ReconstructionThreshold,
    coordinator: Participant,
    pk: frost_secp256k1::VerifyingKey,
    config: &BenchConfig,
) {
    let mut triple_rng = MockCryptoRng::seed_from_u64(55);
    let (triples, _) =
        bench_utils::ot_run_triples(participants, threshold, 2, &config.latency, &mut triple_rng);

    test_utils::bench_simulation(
        "Cait-Sith: triples",
        &|| {
            let mut rng = MockCryptoRng::seed_from_u64(55);
            bench_utils::ot_run_triples(participants, threshold, 2, &config.latency, &mut rng).1
        },
        config.samples,
    );
    test_utils::bench_simulation(
        "Cait-Sith: sign",
        &|| {
            let mut rng = MockCryptoRng::seed_from_u64(77);
            ot_run_sign(
                ot_based_ecdsa::sign,
                participants,
                &triples,
                key_packages,
                threshold,
                coordinator,
                pk,
                &config.latency,
                &mut rng,
            )
        },
        config.samples,
    );
    bench_simulation(
        "Cait-Sith: sign (two rounds)",
        &|| {
            let mut rng = MockCryptoRng::seed_from_u64(77);
            ot_run_sign(
                ot_based_ecdsa::sign_two_rounds,
                participants,
                &triples,
                key_packages,
                threshold,
                coordinator,
                pk,
                &config.latency,
                &mut rng,
            )
        },
        config.samples,
    );
}

fn bench_robust_ecdsa(
    participants: &[Participant],
    key_packages: &[(Participant, ecdsa::KeygenOutput)],
    max_malicious: MaxMalicious,
    coordinator: Participant,
    pk: frost_secp256k1::VerifyingKey,
    config: &BenchConfig,
) {
    test_utils::bench_simulation(
        "RobustEcdsa: sign",
        &|| {
            let mut rng = MockCryptoRng::seed_from_u64(77);
            robust_run_sign(
                participants,
                key_packages,
                max_malicious,
                coordinator,
                pk,
                &config.latency,
                &mut rng,
            )
        },
        config.samples,
    );
}

#[allow(clippy::too_many_arguments)]
fn ot_run_sign<P: Protocol<Output = ecdsa::SignatureOption> + 'static>(
    sign: impl Fn(
        &[Participant],
        Participant,
        Participant,
        ot_based_ecdsa::SignArguments,
        ecdsa::Tweak,
        ecdsa::Scalar,
    ) -> Result<P, InitializationError>,
    participants: &[Participant],
    two_triples: &[(Participant, Vec<TriplePair>)],
    key_packages: &[(Participant, ecdsa::KeygenOutput)],
    threshold: ReconstructionThreshold,
    coordinator: Participant,
    pk: frost_secp256k1::VerifyingKey,
    latency: &LatencyModel,
    rng: &mut MockCryptoRng,
) -> SimulationMetrics {
    let mut sorted_triples = two_triples.to_owned();
    sorted_triples.sort_by_key(|(p, _)| *p);

    let (shares, pubs): (Vec<_>, Vec<_>) =
        sorted_triples.into_iter().flat_map(|(_, vec)| vec).unzip();
    let (shares0, shares1) = bench_utils::split_even_odd(shares);
    let (pub0, pub1) = bench_utils::split_even_odd(pubs);

    let tweak = ecdsa::Tweak::new(frost_core::random_nonzero::<ecdsa::Secp256K1Sha256, _>(rng));
    let msg_hash = frost_secp256k1::Secp256K1ScalarField::random(rng);
    let derived_pk = tweak.derive_verifying_key(&pk).to_element().to_affine();

    let mut protocols: Vec<(
        Participant,
        Box<dyn Protocol<Output = ecdsa::SignatureOption>>,
    )> = Vec::with_capacity(participants.len());
    for (((p, keygen_out), share0), share1) in key_packages.iter().zip(shares0).zip(shares1) {
        let protocol = sign(
            participants,
            coordinator,
            *p,
            ot_based_ecdsa::SignArguments {
                triple0: (share0, pub0[0].clone()),
                triple1: (share1, pub1[0].clone()),
                keygen_out: keygen_out.clone(),
                threshold,
            },
            tweak,
            msg_hash,
        )
        .expect("Signing should succeed");
        protocols.push((*p, Box::new(protocol)));
    }

    let (results, metrics) = test_utils::run_simulation(protocols, latency);
    assert_eq!(results.len(), participants.len());
    let signature = results
        .iter()
        .find_map(|(p, sig)| (*p == coordinator).then(|| sig.clone()).flatten())
        .expect("coordinator should output a signature");
    assert!(signature.verify(&derived_pk, &msg_hash));
    metrics
}

fn robust_run_sign(
    participants: &[Participant],
    key_packages: &[(Participant, ecdsa::KeygenOutput)],
    max_malicious: MaxMalicious,
    coordinator: Participant,
    pk: frost_secp256k1::VerifyingKey,
    latency: &LatencyModel,
    rng: &mut MockCryptoRng,
) -> SimulationMetrics {
    let tweak = ecdsa::Tweak::new(frost_core::random_nonzero::<ecdsa::Secp256K1Sha256, _>(rng));
    let msg_hash = frost_core::random_nonzero::<ecdsa::Secp256K1Sha256, _>(rng);
    let derived_pk = tweak.derive_verifying_key(&pk).to_element().to_affine();

    let mut protocols: Vec<(
        Participant,
        Box<dyn Protocol<Output = ecdsa::SignatureOption>>,
    )> = Vec::with_capacity(participants.len());
    for (p, keygen_out) in key_packages {
        let rng_p = MockCryptoRng::seed_from_u64(rng.next_u64());
        let protocol = robust_ecdsa::sign(
            participants,
            coordinator,
            *p,
            robust_ecdsa::SignArguments {
                keygen_out: keygen_out.clone(),
                max_malicious,
            },
            tweak,
            msg_hash,
            rng_p,
        )
        .expect("Signing should succeed");
        protocols.push((*p, Box::new(protocol)));
    }

    let (results, metrics) = test_utils::run_simulation(protocols, latency);
    assert_eq!(results.len(), participants.len());
    let signature = results
        .iter()
        .find_map(|(p, sig)| (*p == coordinator).then(|| sig.clone()).flatten())
        .expect("coordinator should output a signature");
    assert!(signature.verify(&derived_pk, &msg_hash));
    metrics
}
