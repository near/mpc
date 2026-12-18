use super::domain::DomainRegistry;
use crate::{
    crypto_shared::types::{PublicKeyExtended, serializable::SerializableEdwardsPoint},
    primitives::{
        key_state::{AuthenticatedAccountId, AuthenticatedParticipantId},
        participants::{ParticipantInfo, ParticipantUrl, Participants},
        thresholds::{
            self, GovernanceThreshold, GovernanceThresholdParameters,
            ProposedGovernanceThresholdParameters,
        },
    },
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use mpc_primitives::hash::{DkgTranscriptHash, GenesisHash};
use near_account_id::AccountId;
use near_mpc_contract_interface::types::{
    self as dtos, DomainConfig, DomainId, DomainPurpose, Ed25519PublicKey, Protocol,
    ReconstructionThreshold,
};
use near_sdk::{test_utils::VMContextBuilder, testing_env};
use rand::{RngExt, distr::Uniform};
#[cfg(test)]
use rand::{SeedableRng, rngs::StdRng};
use std::collections::BTreeMap;

const ALL_PROTOCOLS: [Protocol; 4] = [
    Protocol::CaitSith,
    Protocol::Frost,
    Protocol::ConfidentialKeyDerivation,
    Protocol::RobustEcdsa,
];
pub const NUM_PROTOCOLS: usize = ALL_PROTOCOLS.len();

/// Default per-domain reconstruction threshold used by test fixtures. `2` is
/// the minimum valid value (`validate_domain_reconstruction_threshold` requires `t >= 2`).
/// Works for participant counts `>= 3`, which is what `gen_threshold_params`
/// produces — needed because fixtures may include [`RobustEcdsa`](Protocol::RobustEcdsa) domains,
/// whose `2t - 1 <= n` bound becomes `n >= 3` at `t = 2`.
pub const DEFAULT_TEST_RECONSTRUCTION_THRESHOLD: ReconstructionThreshold =
    ReconstructionThreshold::new(2);

/// Generates a valid DomainRegistry covering all protocols, with num_domains total.
pub fn gen_domain_registry(num_domains: usize) -> DomainRegistry {
    let mut domains = Vec::new();
    for i in 0..num_domains {
        let protocol = ALL_PROTOCOLS[i % ALL_PROTOCOLS.len()];
        domains.push(DomainConfig {
            id: DomainId(i as u64 * 2),
            protocol,
            reconstruction_threshold: DEFAULT_TEST_RECONSTRUCTION_THRESHOLD,
            purpose: infer_purpose_from_protocol(protocol),
        });
    }
    DomainRegistry::from_raw_validated(domains, DomainId(num_domains as u64 * 2)).unwrap()
}

/// Generates a valid list of domains to add to the given registry.
pub fn gen_domains_to_add(registry: &DomainRegistry, num_domains: usize) -> Vec<DomainConfig> {
    let mut new_domains = Vec::new();
    for i in 0..num_domains {
        let protocol = ALL_PROTOCOLS[i % ALL_PROTOCOLS.len()];
        new_domains.push(DomainConfig {
            id: DomainId(registry.next_domain_id().0 + i as u64),
            protocol,
            reconstruction_threshold: DEFAULT_TEST_RECONSTRUCTION_THRESHOLD,
            purpose: infer_purpose_from_protocol(protocol),
        });
    }
    new_domains
}
fn gen_random_edwards_point(
    rng: &mut impl RngExt,
) -> (SerializableEdwardsPoint, CompressedEdwardsY) {
    let edwards_point = SerializableEdwardsPoint::random(rng);
    (edwards_point, edwards_point.compress())
}

pub fn bogus_ed25519_public_key_extended(rng: &mut impl RngExt) -> PublicKeyExtended {
    let (edwards_point, compressed_edwards_point) = gen_random_edwards_point(rng);

    PublicKeyExtended::Ed25519 {
        near_public_key_compressed: Ed25519PublicKey::from(compressed_edwards_point),
        edwards_point,
    }
}

pub fn bogus_ed25519_public_key(
    rng: &mut impl RngExt,
) -> near_mpc_contract_interface::types::Ed25519PublicKey {
    let (_, compressed_edwards_point) = gen_random_edwards_point(rng);
    near_mpc_contract_interface::types::Ed25519PublicKey::from(compressed_edwards_point)
}

pub fn bogus_ed25519_near_public_key(rng: &mut impl RngExt) -> near_sdk::PublicKey {
    let (_, compressed_edwards_point) = gen_random_edwards_point(rng);
    near_sdk::PublicKey::from_parts(
        near_sdk::CurveType::ED25519,
        compressed_edwards_point.as_bytes().into(),
    )
    .unwrap()
}

pub fn bogus_tee_verifier_account_id() -> AccountId {
    "tee-verifier.near".parse().unwrap()
}

pub fn bogus_genesis_hash() -> GenesisHash {
    GenesisHash::from([1; 32])
}

pub fn bogus_dkg_transcript_hash() -> DkgTranscriptHash {
    DkgTranscriptHash::from([1; 32])
}

#[test]
fn test_random_public_key() {
    let mut rng = StdRng::seed_from_u64(42);
    let pk1 = bogus_ed25519_near_public_key(&mut rng);
    let pk2 = bogus_ed25519_near_public_key(&mut rng);
    assert_ne!(pk1, pk2, "Random keys should be different");
}

pub fn gen_account_id(rng: &mut impl RngExt) -> AccountId {
    let lower_case = Uniform::new_inclusive(b'a', b'z').unwrap();
    let random_string: String = rng
        .sample_iter(&lower_case)
        .take(12)
        .map(char::from)
        .collect();
    let account_id: String = format!("dummy.account.{}", random_string);
    account_id.parse().unwrap()
}

#[test]
fn test_random_account_id() {
    let mut rng = StdRng::seed_from_u64(42);
    let acc1 = gen_account_id(&mut rng);
    let acc2 = gen_account_id(&mut rng);
    assert_ne!(acc1, acc2, "Random keys should be different");
}

pub fn gen_participant_url(i: usize) -> ParticipantUrl {
    format!("https://www.near{}.com", i).try_into().unwrap()
}

pub fn gen_participant(i: usize, rng: &mut impl RngExt) -> (AccountId, ParticipantInfo) {
    (
        gen_account_id(rng),
        ParticipantInfo {
            url: gen_participant_url(i),
            tls_public_key: bogus_ed25519_public_key(rng),
        },
    )
}

pub fn gen_accounts_and_info(
    n: usize,
    rng: &mut impl RngExt,
) -> BTreeMap<AccountId, ParticipantInfo> {
    (0..n).map(|i| gen_participant(i, rng)).collect()
}

pub fn gen_participants(n: usize, rng: &mut impl RngExt) -> Participants {
    let mut participants = Participants::new();
    for i in 0..n {
        let (account_id, info) = gen_participant(i, rng);
        let _ = participants.insert(account_id, info);
    }
    participants
}

pub fn create_node(
    account_id: &AccountId,
    tls_public_key: &Ed25519PublicKey,
    rng: &mut impl RngExt,
) -> dtos::NodeInfo {
    dtos::NodeInfo {
        account_id: account_id.clone(),
        tls_public_key: tls_public_key.clone(),
        account_public_key: bogus_ed25519_public_key(rng),
    }
}

pub fn node_for(account_id: &AccountId, rng: &mut impl RngExt) -> dtos::NodeInfo {
    let tls_public_key = bogus_ed25519_public_key(rng);
    create_node(account_id, &tls_public_key, rng)
}

pub fn authenticate_as(
    account_id: &AccountId,
    participants: &Participants,
) -> AuthenticatedParticipantId {
    let mut ctx = VMContextBuilder::new();
    ctx.signer_account_id(account_id.clone());
    testing_env!(ctx.build());
    AuthenticatedParticipantId::new(participants).unwrap()
}

pub fn authenticate_account_as(
    account_id: &AccountId,
    participants: &Participants,
) -> AuthenticatedAccountId {
    let mut ctx = VMContextBuilder::new();
    ctx.signer_account_id(account_id.clone());
    testing_env!(ctx.build());
    AuthenticatedAccountId::new(participants).unwrap()
}

/// Build `n` participants and pre-authenticate each, returning the set alongside
/// each participant's [`AuthenticatedParticipantId`].
pub fn gen_authenticated_participants(
    n: usize,
    rng: &mut impl RngExt,
) -> (Participants, Vec<AuthenticatedParticipantId>) {
    let participants = gen_participants(n, rng);
    let auth_ids = participants
        .participants()
        .iter()
        .map(|(account_id, _, _)| authenticate_as(account_id, &participants))
        .collect();
    (participants, auth_ids)
}

pub fn gen_seed(rng: &mut impl RngExt) -> [u8; 32] {
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    seed
}

pub fn gen_threshold_params(max_n: usize, rng: &mut impl RngExt) -> GovernanceThresholdParameters {
    // Lower bound is 3 (not 2) so the produced parameters are compatible with
    // every protocol — `RobustEcdsa` requires `n >= 2t - 1`, which forces
    // `n >= 3` even at the minimum `t = 2`.
    let n: usize = rng.random_range(3..max_n + 1);
    let k_min = thresholds::governance_threshold_lower_relative_bound(n as u64) as usize;
    let k_max = thresholds::governance_threshold_upper_relative_bound(n as u64) as usize;
    let k = rng.random_range(k_min..k_max + 1);
    GovernanceThresholdParameters::new(gen_participants(n, rng), GovernanceThreshold::new(k as u64))
        .unwrap()
}

/// Like [`gen_threshold_params`] but wrapped as a proposal with an empty
/// (no-change) set of per-domain threshold updates — the shape
/// `vote_new_parameters` accepts.
pub fn gen_proposed_threshold_params(
    max_n: usize,
    rng: &mut impl RngExt,
) -> ProposedGovernanceThresholdParameters {
    ProposedGovernanceThresholdParameters::new(gen_threshold_params(max_n, rng), BTreeMap::new())
}

/// Infer a default purpose from the protocol.
/// Used during migration from old state that lacks the `purpose` field.
pub fn infer_purpose_from_protocol(protocol: Protocol) -> DomainPurpose {
    match protocol {
        Protocol::ConfidentialKeyDerivation => DomainPurpose::CKD,
        Protocol::CaitSith | Protocol::Frost | Protocol::RobustEcdsa => DomainPurpose::Sign,
    }
}
