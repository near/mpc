//! Gas regression tests for the [`Participants`] struct using sandbox tests.
//!
//! These tests measure actual on-chain gas consumption for contract operations
//! that involve [`Participants`] and assert they stay within expected bounds.
//!
//! Run with:
//! ```sh
//! cargo test -p mpc-contract participants_gas
//! ```
//!
//! [`Participants`]: mpc_contract::primitives::participants::Participants

use crate::sandbox::{
    common,
    utils::{
        contract_build,
        sandbox_mpc_contract::{SandboxMpcContract, SandboxMpcContractExt as _},
        shared_key_utils,
    },
};
use near_account_id::AccountId;
use near_mpc_contract_interface::types::{
    AttemptId, DomainConfig, DomainId, DomainPurpose, EpochId, KeyForDomain, Keyset, Protocol,
    ReconstructionThreshold,
};
use near_sdk::Gas;
use near_workspaces::Account;
use rand::{SeedableRng, rngs::StdRng};
use rstest::rstest;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use test_utils::sandbox::SandboxWorker;

/// Path to gas thresholds configuration file.
const GAS_THRESHOLDS_FILE: &str = "gas_thresholds.json";

/// Gas thresholds configuration loaded from [`GAS_THRESHOLDS_FILE`].
#[derive(Debug, Deserialize)]
struct GasThresholdsConfig {
    /// Percentage added to thresholds to account for gas fluctuations.
    /// TODO(#1821): Investigate and reduce gas cost variability.
    buffer_percent: f64,
    /// Gas thresholds keyed by participant count.
    thresholds: BTreeMap<usize, GasThresholds>,
}

/// Gas threshold values for [`Participants`] operations.
/// Note: JSON stores values in GGas, converted to Gas on load.
#[derive(Debug, Deserialize)]
struct GasThresholds {
    /// Gas cost for calling [`Participants::len`].
    len: Gas,
    /// Gas cost for calling [`Participants::is_participant`].
    is_participant: Gas,
    /// Gas cost for calling [`Participants::info`].
    info: Gas,
    /// Gas cost for calling [`Participants::validate`].
    validate: Gas,
    /// Gas cost for borsh-serializing [`Participants`].
    serialization: Gas,
    /// Gas cost for calling [`Participants::insert`].
    insert: Gas,
    /// Gas cost for calling [`Participants::update_info`].
    update_info: Gas,
}

impl GasThresholdsConfig {
    fn load() -> Self {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sandbox")
            .join(GAS_THRESHOLDS_FILE);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn participant_counts(&self) -> Vec<usize> {
        self.thresholds.keys().copied().collect()
    }

    fn get(&self, n: usize) -> GasThresholds {
        let t = self.thresholds.get(&n).unwrap();
        GasThresholds {
            len: self.apply_buffer(t.len),
            is_participant: self.apply_buffer(t.is_participant),
            info: self.apply_buffer(t.info),
            validate: self.apply_buffer(t.validate),
            serialization: self.apply_buffer(t.serialization),
            insert: self.apply_buffer(t.insert),
            update_info: self.apply_buffer(t.update_info),
        }
    }

    fn apply_buffer(&self, ggas_from_json: Gas) -> Gas {
        let ggas = ggas_from_json.as_gas(); // JSON value is in GGas, parsed as raw gas
        let buffered = (ggas as f64 * (1.0 + self.buffer_percent / 100.0)).ceil() as u64;
        Gas::from_ggas(buffered)
    }
}

/// Test environment for a specific participant count.
struct TestEnv {
    /// The deployed MPC signer contract instance.
    contract: SandboxMpcContract,
    /// Single real account used to make all benchmark calls.
    caller: Account,
    /// Fake participant account IDs for lookup benchmarks (first/middle/last).
    account_ids: Vec<AccountId>,
    /// Total number of participants registered in the contract.
    n_participants: usize,
    _worker: SandboxWorker,
}

impl TestEnv {
    fn first_account(&self) -> &AccountId {
        &self.account_ids[0]
    }

    fn middle_account(&self) -> &AccountId {
        &self.account_ids[self.n_participants / 2]
    }

    fn last_account(&self) -> &AccountId {
        &self.account_ids[self.n_participants - 1]
    }
}

/// Gas regression test cases parametrized by method.
///
/// Each case tests a specific [`Participants`](mpc_contract::primitives::participants::Participants)
/// operation across all participant counts defined in [`GAS_THRESHOLDS_FILE`],
/// asserting gas consumption stays within thresholds.
#[rstest]
#[case::len("bench_participants_len", |t: &GasThresholds| t.len, false, false)]
#[case::is_participant("bench_is_participant", |t: &GasThresholds| t.is_participant, true, false)]
#[case::info("bench_participant_info", |t: &GasThresholds| t.info, true, false)]
#[case::validate("bench_participants_validate", |t: &GasThresholds| t.validate, false, false)]
#[case::serialization("bench_participants_serialization_size", |t: &GasThresholds| t.serialization, false, false)]
#[case::insert("bench_participants_insert", |t: &GasThresholds| t.insert, false, true)]
#[case::update_info("bench_participants_update_info", |t: &GasThresholds| t.update_info, true, true)]
#[tokio::test]
async fn gas_regression(
    #[case] method: &str,
    #[case] get_threshold: fn(&GasThresholds) -> Gas,
    #[case] use_lookups: bool,
    #[case] running_state: bool,
) {
    let mut rng = StdRng::seed_from_u64(42);
    run_gas_regression(method, get_threshold, use_lookups, running_state, &mut rng).await;
}

/// Runs a gas regression test across all participant counts defined in the config.
///
/// For each participant count (as defined in [`GAS_THRESHOLDS_FILE`]), this function:
/// 1. Sets up a test environment with that many participants
/// 2. Calls the specified benchmark method on the contract
/// 3. Asserts that gas consumption stays within the configured threshold
///
/// The `use_lookups` flag runs the benchmark against first/middle/last/missing accounts
/// to test lookup performance at different positions. The `running_state` flag determines
/// whether the contract is initialized in [`Running`](mpc_contract::state::ProtocolContractState::Running)
/// state (required for mutation operations).
async fn run_gas_regression<F>(
    method: &str,
    get_threshold: F,
    use_lookups: bool,
    running_state: bool,
    rng: &mut impl rand_core::CryptoRngCore,
) where
    F: Fn(&GasThresholds) -> Gas,
{
    let config = GasThresholdsConfig::load();

    for n in config.participant_counts() {
        println!("\n  Testing with {} participants...", n);
        let env = if running_state {
            setup_test_env_running(n, rng).await
        } else {
            setup_test_env(n, rng).await
        };
        let threshold = get_threshold(&config.get(n));
        if use_lookups {
            run_bench_lookups(&env, method, threshold).await;
        } else {
            run_bench(&env, method, None, threshold).await;
        }
    }
}

/// Run a benchmark contract method and assert gas is within threshold.
async fn run_bench(env: &TestEnv, method: &str, args: Option<serde_json::Value>, max_gas: Gas) {
    let mut call = env.caller.call(env.contract.id(), method);
    if let Some(a) = args {
        call = call.args_json(a);
    }
    let result = call.max_gas().transact().await.unwrap();
    assert!(
        result.is_success(),
        "Contract call to '{}' failed. Method may not exist. \
         Ensure contract was built with --features=test-utils. \
         Failures: {:?}",
        method,
        result.failures()
    );
    let gas_burnt = result.total_gas_burnt;
    assert_gas_within_threshold(method, gas_burnt, max_gas);
}

/// Run a benchmark for account lookups (first, middle, last, missing).
async fn run_bench_lookups(env: &TestEnv, method: &str, max_gas: Gas) {
    let missing: AccountId = "missing.account.near".parse().unwrap();

    for (label, account_id) in [
        ("first", env.first_account()),
        ("middle", env.middle_account()),
        ("last", env.last_account()),
        ("missing", &missing),
    ] {
        let result = env
            .caller
            .call(env.contract.id(), method)
            .args_json(json!({ "account_id": account_id }))
            .max_gas()
            .transact()
            .await
            .unwrap();
        assert!(
            result.is_success(),
            "Contract call to '{}' with account '{}' failed. Method may not exist. \
             Ensure contract was built with --features=test-utils. \
             Failures: {:?}",
            method,
            account_id,
            result.failures()
        );
        let gas_burnt = result.total_gas_burnt;
        assert_gas_within_threshold(&format!("{}[{}]", method, label), gas_burnt, max_gas);
    }
}

fn assert_gas_within_threshold(operation: &str, gas_burnt: Gas, max_gas: Gas) {
    let gas_ggas = gas_burnt.as_gas() as f64 / 1_000_000_000.0;
    let max_ggas = max_gas.as_gas() as f64 / 1_000_000_000.0;
    assert!(
        gas_burnt <= max_gas,
        "GAS REGRESSION: {} used {:.2} GGas but threshold is {:.2} GGas ({:.1}% over)",
        operation,
        gas_ggas,
        max_ggas,
        (gas_ggas / max_ggas - 1.0) * 100.0
    );
    println!(
        "  ✓ {}: {:.2} GGas (limit: {:.2} GGas)",
        operation, gas_ggas, max_ggas
    );
}

async fn setup_test_env(n_participants: usize, rng: &mut impl rand_core::CryptoRngCore) -> TestEnv {
    setup_test_env_with_state(n_participants, false, rng).await
}

/// Setup for tests that need [`Running`](mpc_contract::state::ProtocolContractState::Running) state (mutation operations).
async fn setup_test_env_running(
    n_participants: usize,
    rng: &mut impl rand_core::CryptoRngCore,
) -> TestEnv {
    setup_test_env_with_state(n_participants, true, rng).await
}

async fn setup_test_env_with_state(
    n_participants: usize,
    running_state: bool,
    rng: &mut impl rand_core::CryptoRngCore,
) -> TestEnv {
    let worker = test_utils::sandbox::start_sandbox().await.unwrap();
    let wasm = contract_build::current_contract_with_bench_methods();
    let contract = worker.dev_deploy(wasm).await.unwrap();
    let contract = SandboxMpcContract::from_deployed(&worker, contract);
    let account_ids: Vec<AccountId> = (0..n_participants)
        .map(|i| format!("node-{i}.test.near").parse().unwrap())
        .collect();
    let participants = common::candidates(Some(account_ids.clone()), rng);

    let threshold_params = common::make_threshold_params(&participants);
    if running_state {
        // Create a dummy domain and keyset for running state
        let domain_id = DomainId(0);
        let domain = DomainConfig {
            id: domain_id,
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        };
        let (dto_pk, _) = shared_key_utils::new_secp256k1(rng);
        let key = KeyForDomain {
            attempt: AttemptId::new(),
            domain_id,
            key: dto_pk.into(),
        };
        let keyset = Keyset::new(EpochId::new(1), vec![key]);
        let domains = vec![domain];
        let next_domain_id = DomainId(domains.len() as u64 + 1);
        common::init_contract_running(
            &contract,
            domains,
            next_domain_id,
            keyset,
            threshold_params,
            None,
        )
        .await;
    } else {
        common::init_contract(&contract, threshold_params, None).await;
    }

    let caller = worker.root_account().unwrap();

    TestEnv {
        contract,
        caller,
        account_ids,
        n_participants,
        _worker: worker,
    }
}
