mod common;

use blstrs::G2Projective;
use rand_core::{RngCore as _, SeedableRng as _};

use threshold_signatures::{
    confidential_key_derivation::{
        self, AppId, CKDOutputOption, PublicVerificationKey,
        ciphersuite::{self, Field as _, G1Projective, Group as _},
        protocol,
    },
    participants::Participant,
    test_utils::MockCryptoRng,
};

use crate::common::GenProtocol;
type C = threshold_signatures::confidential_key_derivation::BLS12381SHA256;
type Scalar = threshold_signatures::Scalar<C>;

#[test]
fn test_ckd() {
    let mut rng = MockCryptoRng::seed_from_u64(42);

    // Create the app necessary items
    let app_id = AppId::try_from(b"Near App").unwrap();
    let app_sk = Scalar::random(&mut rng);
    let app_pk = G1Projective::generator() * app_sk;

    // create participants
    let threshold = 2;
    let participants = common::generate_participants(3);

    let keys = common::run_keygen(&participants, threshold.into(), &mut rng);

    assert_eq!(keys.len(), participants.len());

    let public_key = keys.get(&participants[0]).unwrap().public_key;
    let coordinator = common::choose_coordinator_at_random(&participants, &mut rng);

    let mut protocols: GenProtocol<CKDOutputOption> = Vec::with_capacity(participants.len());

    for p in &participants {
        let key_pair = keys.get(p).unwrap();

        let protocol = protocol::ckd(
            &participants,
            coordinator,
            *p,
            key_pair.clone(),
            app_id.clone(),
            app_pk,
            MockCryptoRng::seed_from_u64(rng.next_u64()),
        )
        .unwrap();

        protocols.push((*p, Box::new(protocol)));
    }

    let result = common::run_protocol(protocols).unwrap();

    // test one single some for the coordinator
    let mut some_iter = result.into_iter().filter(|(_, ckd)| ckd.is_some());

    let ckd = some_iter
        .next()
        .map(|(_, c)| c.unwrap())
        .expect("Expected exactly one Some(CKDCoordinatorOutput)");
    assert!(
        some_iter.next().is_none(),
        "More than one Some(CKDCoordinatorOutput)"
    );

    // compute msk . H(app_id)
    let confidential_key = ckd.unmask(app_sk);
    assert!(ciphersuite::verify_signature(&public_key, &app_id, &confidential_key).is_ok());

    let participant_keys = keys.into_iter().collect::<Vec<_>>();

    let mut new_participants = participants.clone();
    new_participants.push(Participant::from(20u32));
    let new_threshold = 3;

    let new_keys = common::run_reshare(
        &participants,
        &public_key,
        participant_keys.as_slice(),
        threshold.into(),
        new_threshold.into(),
        &new_participants,
        &mut rng,
    );
    let new_public_key = new_keys.get(&participants[0]).unwrap().public_key;

    assert_eq!(public_key, new_public_key);
}

#[test]
fn test_ckd_pv() {
    let mut rng = MockCryptoRng::seed_from_u64(42);

    // Create the app necessary items
    let app_id = AppId::try_from(b"Near App").unwrap();
    let app_sk = Scalar::random(&mut rng);
    let app_pk = PublicVerificationKey::new(
        G1Projective::generator() * app_sk,
        G2Projective::generator() * app_sk,
    );

    // create participants
    let threshold = 2;
    let participants = common::generate_participants(3);

    let keys = common::run_keygen(&participants, threshold.into(), &mut rng);

    assert_eq!(keys.len(), participants.len());

    let public_key = keys.get(&participants[0]).unwrap().public_key;
    let coordinator = common::choose_coordinator_at_random(&participants, &mut rng);

    let mut protocols: GenProtocol<CKDOutputOption> = Vec::with_capacity(participants.len());

    for p in &participants {
        let key_pair = keys.get(p).unwrap();

        let protocol = confidential_key_derivation::ckd_pv(
            &participants,
            coordinator,
            *p,
            key_pair.clone(),
            app_id.clone(),
            app_pk.clone(),
            MockCryptoRng::seed_from_u64(rng.next_u64()),
        )
        .unwrap();

        protocols.push((*p, Box::new(protocol)));
    }

    let result = common::run_protocol(protocols).unwrap();

    // test one single some for the coordinator
    let mut some_iter = result.into_iter().filter(|(_, ckd)| ckd.is_some());

    let ckd = some_iter
        .next()
        .map(|(_, c)| c.unwrap())
        .expect("Expected exactly one Some(CKDCoordinatorOutput)");
    assert!(
        some_iter.next().is_none(),
        "More than one Some(CKDCoordinatorOutput)"
    );

    // compute msk . H(app_id)
    let confidential_key = ckd.unmask(app_sk);
    assert!(ciphersuite::verify_signature(&public_key, &app_id, &confidential_key).is_ok());

    let participant_keys = keys.into_iter().collect::<Vec<_>>();

    let mut new_participants = participants.clone();
    new_participants.push(Participant::from(20u32));
    let new_threshold = 3;

    let new_keys = common::run_reshare(
        &participants,
        &public_key,
        participant_keys.as_slice(),
        threshold.into(),
        new_threshold.into(),
        &new_participants,
        &mut rng,
    );
    let new_public_key = new_keys.get(&participants[0]).unwrap().public_key;

    assert_eq!(public_key, new_public_key);
}
