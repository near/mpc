use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context;
use backon::{ConstantBuilder, Retryable};
use ed25519_dalek::SigningKey;
use near_contract_transport::{
    NearKitCaller, NearKitViewError, NearToken, Subscription, WatchContractState,
};
use near_indexer_primitives::CryptoHash;
use near_kit::AccountId;
use near_kit::SigningNear;
use near_kit::transaction::ExecutedOptimistic;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::{
    client::MpcContractHandle,
    types::{
        AccountId as ContractAccountId, Attestation, AuthScheme, BackupServiceInfo, BlockCount,
        CKDAppPublicKey, CKDRequestArgs, ChainEntry, ChainRouting, DestinationNodeInfo,
        DomainConfig, DomainId, DomainPurpose, Ed25519PublicKey, EpochId, ForeignChain,
        ForeignChainsConfigs, GenesisHash, GovernanceThreshold, GovernanceThresholdParameters,
        InitConfig, MigrationInfo, MockAttestation, ParticipantId, ParticipantInfo, ParticipantUrl,
        Participants, Payload, ProposedGovernanceThresholdParameters, Protocol,
        ProtocolContractState, ProviderConfig, ProviderId, ReconstructionThreshold,
        SignRequestArgs, TeeVerifierCodeHash, Update,
    },
};
use rand::{SeedableRng, rngs::StdRng};
use tokio::sync::OnceCell;

use crate::blockchain::{DeployedContract, NearBlockchain};
use crate::caller::CallMpc;
use crate::conversions::ToNearKey;
use crate::mpc_node::{self, MpcNode, MpcNodeSetup, MpcNodeSetupArgs, NodePorts};
use crate::near_sandbox::NearSandbox;
use crate::test_dir::TestDir;
use test_port_allocator::TestPorts;

const SANDBOX_ROOT_ACCOUNT: &str = "sandbox";
const SANDBOX_ROOT_SECRET_KEY: &str = near_sandbox::config::DEFAULT_GENESIS_ACCOUNT_PRIVATE_KEY;
const POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const DEFAULT_TRIPLES_TO_BUFFER: usize = 20;
// Concurrent e2e tests on a shared CI runner can stretch triple generation
// past 120 s; the most pressure-sensitive consumer is `wait_for_triples` (see
// `parallel_sign_calls` test).
pub const CLUSTER_WAIT_TIMEOUT: Duration = Duration::from_mins(4);
pub const VOTE_KEY_EVENT_TIMEOUT: Duration = Duration::from_secs(30);
pub const PARTICIPANT_ATTESTATIONS_TIMEOUT: Duration = Duration::from_mins(2);
const CONTRACT_INIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Account id for node `i`. Single source for the cluster's node naming.
fn node_account(i: usize) -> AccountId {
    format!("node{i}.{SANDBOX_ROOT_ACCOUNT}")
        .parse()
        .expect("node account must be a valid account id")
}

fn tee_verifier_account() -> AccountId {
    format!("tee-verifier.{SANDBOX_ROOT_ACCOUNT}")
        .parse()
        .expect("tee-verifier account must be a valid account id")
}

// The default `key_event_timeout_blocks` is sized for mainnet (~600 ms
// blocks). The e2e sandbox runs ~8 blocks/s, so override it to 240 blocks
// (~30 s) to leave room for resharing when concurrent e2e tests load the
// runner.
const KEY_EVENT_TIMEOUT_BLOCKS: BlockCount = BlockCount::new(240);
const CONTRACT_DEPLOY_TIMEOUT: Duration = Duration::from_secs(15);
const PROPOSER_NODE_INDEX: usize = 0;

// Seed offsets for `generate_deterministic_key` — each range holds up to 100 keys.
const KEY_SEED_NEAR_SIGNER: u64 = 0;
const KEY_SEED_P2P: u64 = 100;
const KEY_SEED_OPERATOR: u64 = 200;
const KEY_SEED_MIGRATION_P2P: u64 = 300;
const KEY_SEED_MIGRATION_NEAR_SIGNER: u64 = 400;
const KEY_SEED_TEE_VERIFIER: u64 = 500;

/// Configuration for creating a new [`MpcCluster`].
pub struct MpcClusterConfig {
    /// Number of MPC nodes to start.
    pub num_nodes: usize,
    /// GovernanceThreshold for signing (number of nodes required).
    pub threshold: usize,
    /// Signature domains to initialize after contract setup.
    pub domains: Vec<DomainConfig>,
    /// Path to the mpc-node binary. If multiple paths, each node gets the corresponding one.
    pub binary_paths: Vec<PathBuf>,
    /// Compiled contract WASM bytes (pre-compiled by the test).
    pub contract_wasm: Vec<u8>,
    /// Compiled tee-verifier WASM bytes (pre-compiled by the test).
    pub tee_verifier_wasm: Vec<u8>,
    /// Port seed for the port allocator (must be unique across parallel tests).
    pub port_seed: u16,
    /// Triple buffer size per node.
    pub triples_to_buffer: usize,
    /// Version of the `near-sandbox` binary (e.g. `"2.6.3"`, `"2.10.4"`).
    pub sandbox_version: String,
    /// Protocol the sandbox starts at. If `None`, the binary's latest.
    pub sandbox_protocol_version: Option<u32>,
    /// Parent of the directory holding all test artifacts (logs, configs, DB).
    /// If `None`, `E2E_HOME_BASE` is used, else the system temp dir.
    pub home_base: Option<PathBuf>,
    /// Indices (into the node array) of nodes that are initial participants.
    /// An empty vec means all nodes are participants. Set to a subset to start
    /// extra non-participant nodes (useful for resharing and attestation tests).
    pub initial_participant_indices: Vec<usize>,
    /// Migration targets: each entry is a source node index. The i-th entry
    /// produces a target node at index `num_nodes + i` that shares the
    /// source's NEAR account but gets a distinct P2P key. Started with the
    /// cluster so their indexers sync before blocks accumulate (`start_near_node`
    /// blocks until synced).
    pub migration_targets: Vec<usize>,
    /// Wire format used when calling `init`. See [`ContractInitFormat`].
    pub init_format: ContractInitFormat,
    pub foreign_chains: ForeignChainsClusterConfig,
    pub tls_trust_roots: Option<PathBuf>,
}

#[derive(Default)]
pub struct ForeignChainsClusterConfig {
    /// Per-node configs. If empty, all nodes get the default (empty) config;
    /// if non-empty, must have exactly `num_nodes` entries.
    pub node_configs: Vec<mpc_node_config::ForeignChainsConfig>,
    pub whitelist: BTreeMap<ForeignChain, ChainEntry>,
}

/// One whitelist provider per local provider; providers that share a host match only the first.
pub fn chain_entry_matching(
    config: &mpc_node_config::ForeignChainConfig,
    quorum: u64,
) -> ChainEntry {
    let providers = config.providers.clone().map(|name, provider| {
        let (base_url, auth_scheme) = match provider.auth {
            mpc_node_config::AuthConfig::None => (provider.rpc_url, AuthScheme::None),
            mpc_node_config::AuthConfig::Path { placeholder, .. } => {
                let (base_url, _) = provider
                    .rpc_url
                    .split_once(placeholder.as_str())
                    .unwrap_or((&provider.rpc_url, ""));
                (base_url.to_string(), AuthScheme::Path { placeholder })
            }
            mpc_node_config::AuthConfig::Header { name, scheme, .. } => (
                provider.rpc_url,
                AuthScheme::Header {
                    name: name.to_string(),
                    scheme,
                },
            ),
            mpc_node_config::AuthConfig::Query { name, .. } => {
                (provider.rpc_url, AuthScheme::Query { name })
            }
        };
        (
            ProviderId(name.to_string()),
            ProviderConfig {
                base_url,
                auth_scheme,
                chain_routing: ChainRouting::Embedded,
            },
        )
    });
    ChainEntry { providers, quorum }
}

/// JSON wire format used for the contract's `init` call.
///
/// Scaffold for cross-version compatibility: when a wire-breaking change to
/// `init` lands, add a `Legacy*` variant emitting the now-old shape as raw JSON
/// ([`MpcContractHandle::init`] only speaks the current format) and branch on it
/// in `init_contract` so tests can still target the previous production
/// contract. After the breaking change has rolled out to Mainnet/Testnet, drop
/// the obsolete variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ContractInitFormat {
    /// Current [`GovernanceThresholdParameters`] shape.
    #[default]
    Current,
}

impl MpcClusterConfig {
    /// Sensible defaults for a basic E2E test.
    ///
    /// - 3 nodes, 2-of-3 threshold
    /// - All 3 standard domains (Secp256k1, Edwards25519, Bls12381)
    /// - 20 triples per node
    pub fn default_for_test(
        port_seed: u16,
        contract_wasm: Vec<u8>,
        tee_verifier_wasm: Vec<u8>,
    ) -> Self {
        Self {
            num_nodes: 3,
            threshold: 2,
            domains: vec![
                DomainConfig {
                    id: DomainId(0),
                    protocol: Protocol::CaitSith,
                    reconstruction_threshold: ReconstructionThreshold::new(2),
                    purpose: DomainPurpose::Sign,
                },
                DomainConfig {
                    id: DomainId(1),
                    protocol: Protocol::Frost,
                    reconstruction_threshold: ReconstructionThreshold::new(2),
                    purpose: DomainPurpose::Sign,
                },
                DomainConfig {
                    id: DomainId(2),
                    protocol: Protocol::ConfidentialKeyDerivation,
                    reconstruction_threshold: ReconstructionThreshold::new(2),
                    purpose: DomainPurpose::CKD,
                },
            ],
            binary_paths: vec![default_mpc_binary_path()],
            contract_wasm,
            tee_verifier_wasm,
            port_seed,
            triples_to_buffer: DEFAULT_TRIPLES_TO_BUFFER,
            sandbox_version: test_utils::DEFAULT_SANDBOX_VERSION.to_string(),
            sandbox_protocol_version: None,
            home_base: None,
            initial_participant_indices: vec![],
            migration_targets: vec![],
            init_format: ContractInitFormat::Current,
            foreign_chains: ForeignChainsClusterConfig::default(),
            tls_trust_roots: None,
        }
    }

    /// Returns the resolved participant indices.
    /// An empty `initial_participant_indices` means all nodes are participants.
    pub fn participant_indices(&self) -> Vec<usize> {
        if self.initial_participant_indices.is_empty() {
            (0..self.num_nodes).collect()
        } else {
            self.initial_participant_indices.clone()
        }
    }

    /// Attestation-storage grants each node's account needs, by node index: one for the node
    /// itself, plus one for each migration target, which attests under its source's account
    /// with a new TLS key.
    fn attestation_grants(&self) -> Vec<u32> {
        let mut grants = vec![1; self.num_nodes];
        for &source_idx in &self.migration_targets {
            grants[source_idx] += 1;
        }
        grants
    }

    fn validate(&self) -> anyhow::Result<()> {
        for (i, &source_idx) in self.migration_targets.iter().enumerate() {
            anyhow::ensure!(
                source_idx < self.num_nodes,
                "migration_targets[{i}]: source index {source_idx} must be < num_nodes ({})",
                self.num_nodes,
            );
        }
        Ok(())
    }
}

fn default_mpc_binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release/mpc-node")
}

/// A running MPC test cluster with a deployed contract and N mpc-node processes.
///
/// Orchestrates the full test environment: sandbox -> contract ->
/// accounts -> attestations -> domains -> mpc-node processes.
///
/// All nodes are killed when dropped.
pub struct MpcCluster {
    pub sandbox: NearSandbox,
    pub blockchain: NearBlockchain,
    pub contract: DeployedContract,
    pub mpc_contract_handle: MpcContractHandle<NearKitCaller<SigningNear<ExecutedOptimistic>>>,
    state_subscription: Subscription<ProtocolContractState, NearKitViewError>,
    migration_info_subscription: OnceCell<Subscription<MigrationInfo, NearKitViewError>>,
    pub nodes: Vec<MpcNodeState>,
    pub node_keys: Vec<SigningKey>,
    /// Separate access keys used by the test to cast votes on node accounts.
    /// Disjoint from `node_keys` so the MPC node's own nonce sequence is never disturbed.
    pub operator_keys: Vec<SigningKey>,
    pub threshold: usize,
    pub user_accounts: HashMap<AccountId, SigningKey>,
    pub ports: TestPorts,
    pub test_dir: TestDir,
}

impl MpcCluster {
    pub fn contract_id(&self) -> &near_account_id::AccountId {
        self.contract.account_id()
    }
    /// Create the full cluster: start sandbox, deploy contract,
    /// create accounts, submit attestations, add domains, spawn mpc-node
    /// binaries, and wait for Running state.
    pub async fn start(config: MpcClusterConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let test_dir = TestDir::new(config.home_base.as_deref())?;
        Self::start_in(&test_dir, config).await.map_err(|error| {
            test_dir.keep();
            error.context(format!(
                "cluster artifacts preserved in {}",
                test_dir.path().display()
            ))
        })
    }

    async fn start_in(test_dir: &TestDir, config: MpcClusterConfig) -> anyhow::Result<Self> {
        let threshold = config.threshold;
        let ports = TestPorts::e2e_tests(config.port_seed);

        let sandbox = NearSandbox::start(
            &ports,
            &config.sandbox_version,
            config.sandbox_protocol_version,
        )
        .await?;
        let root_secret_key: near_kit::signer::SecretKey = SANDBOX_ROOT_SECRET_KEY
            .parse()
            .context("invalid sandbox root secret key")?;
        let chain_id = sandbox.chain_id()?;
        let blockchain = NearBlockchain::new(
            &sandbox.rpc_url(),
            &chain_id,
            SANDBOX_ROOT_ACCOUNT.parse()?,
            root_secret_key,
        );
        let genesis_hash = blockchain.genesis_hash().await?;

        let contract_key = generate_deterministic_key(255);
        let contract_account: AccountId = format!("mpc.{SANDBOX_ROOT_ACCOUNT}").parse()?;
        let (mut node_keys, node_near_keys, node_p2p_keys, mut operator_keys) =
            generate_signing_keys(u64::try_from(config.num_nodes).unwrap());

        // Pre-generate keys for migration target nodes.
        // Migration targets share the source's NEAR account and operator
        // (mirroring the production scenario of one operator managing both
        // the old and new node), but get a fresh NEAR signer key so the new
        // node's transactions are distinguishable from the source's.
        for (i, &source_idx) in config.migration_targets.iter().enumerate() {
            let target_idx = config.num_nodes + i;
            node_keys.push(generate_deterministic_key(
                KEY_SEED_MIGRATION_NEAR_SIGNER + target_idx as u64,
            ));
            operator_keys.push(operator_keys[source_idx].clone());
        }

        let contract = deploy_contract(
            &blockchain,
            &contract_account,
            &contract_key,
            &config.contract_wasm,
        )
        .await?;
        let mpc_contract_handle =
            MpcContractHandle::new(contract.client(), contract_account.clone());
        let state_subscription = mpc_contract_handle.state().subscribe().await;

        let participant_indices = config.participant_indices();

        create_node_accounts(&blockchain, &node_near_keys, &operator_keys).await?;

        init_contract(
            &blockchain,
            &contract,
            &mpc_contract_handle,
            &state_subscription,
            &ports,
            InitContractArgs {
                near_keys: node_near_keys.clone(),
                attestation_grants: config.attestation_grants(),
                p2p_keys: node_p2p_keys.clone(),
                threshold: config.threshold,
                participant_indices: participant_indices.clone(),
                init_format: config.init_format,
                tee_verifier_account_id: tee_verifier_account(),
                genesis_hash,
            },
        )
        .await?;

        deploy_and_trust_tee_verifier(
            &blockchain,
            &contract,
            &config.tee_verifier_wasm,
            &operator_keys,
            &participant_indices,
        )
        .await?;

        // Start MPC nodes BEFORE adding domains: key generation requires running nodes.
        let mut nodes = start_mpc_nodes(
            &config,
            &sandbox,
            &node_near_keys,
            &node_p2p_keys,
            &contract_account,
            genesis_hash,
            test_dir.path(),
            &ports,
        )?;

        ensure_nodes_alive(&mut nodes).await?;

        if !config.domains.is_empty() {
            // Only participants can vote to add domains.
            add_initial_domains(
                &blockchain,
                &contract,
                &state_subscription,
                &operator_keys,
                &participant_indices,
                &config.domains,
            )
            .await?;
        }

        let user_accounts = create_user_accounts(&blockchain, 1).await?;

        tracing::info!("MPC cluster is ready");

        Ok(Self {
            sandbox,
            blockchain,
            contract,
            mpc_contract_handle,
            state_subscription,
            migration_info_subscription: OnceCell::new(),
            nodes,
            node_keys,
            operator_keys,
            threshold,
            user_accounts,
            ports,
            test_dir: test_dir.clone(),
        })
    }

    /// Kill specific nodes. `node_keys` is not affected — indices are stable
    /// because remove+insert preserves the position.
    pub fn kill_nodes(&mut self, indices: &[usize]) -> anyhow::Result<()> {
        for &idx in indices {
            anyhow::ensure!(
                idx < self.nodes.len(),
                "node index {idx} out of bounds (have {} nodes)",
                self.nodes.len()
            );
            let state = self.nodes.remove(idx);
            let new_state = match state {
                MpcNodeState::Running(node) => MpcNodeState::Stopped(node.kill()),
                MpcNodeState::Stopped(setup) => {
                    tracing::warn!(node = idx, "node already stopped");
                    MpcNodeState::Stopped(setup)
                }
            };
            self.nodes.insert(idx, new_state);
        }
        Ok(())
    }

    /// Send SIGTERM to a running node and wait up to `grace` for it to exit on
    /// its own. Returns the exit status — `status.code().is_some()` indicates
    /// the process exited cleanly via its own main() (i.e. our SIGTERM handler
    /// ran), while `status.signal().is_some()` indicates the OS terminated it
    /// (i.e. there was no handler).
    pub fn terminate_node_with_sigterm(
        &mut self,
        idx: usize,
        grace: std::time::Duration,
    ) -> anyhow::Result<std::process::ExitStatus> {
        anyhow::ensure!(
            idx < self.nodes.len(),
            "node index {idx} out of bounds (have {} nodes)",
            self.nodes.len()
        );
        let state = self.nodes.remove(idx);
        let (status, setup) = match state {
            MpcNodeState::Running(node) => node.terminate_with_sigterm(grace)?,
            MpcNodeState::Stopped(setup) => {
                self.nodes.insert(idx, MpcNodeState::Stopped(setup));
                anyhow::bail!("node {idx} already stopped; cannot SIGTERM");
            }
        };
        self.nodes.insert(idx, MpcNodeState::Stopped(setup));
        Ok(status)
    }

    pub fn start_nodes(&mut self, indices: &[usize]) -> anyhow::Result<()> {
        for &idx in indices {
            let state = self.nodes.remove(idx);
            let new_state = match state {
                MpcNodeState::Stopped(setup) => MpcNodeState::Running(setup.start()?),
                MpcNodeState::Running(node) => {
                    tracing::warn!(node = idx, "node already running");
                    MpcNodeState::Running(node)
                }
            };
            self.nodes.insert(idx, new_state);
        }
        Ok(())
    }

    /// Reset stopped nodes to a clean state and start them, waiting for each
    /// node's health endpoint before returning. This ensures the node's web
    /// server and indexer are running before proceeding.
    pub async fn reset_and_start_nodes(&mut self, indices: &[usize]) -> anyhow::Result<()> {
        for &idx in indices {
            let state = self.nodes.remove(idx);
            let new_state = match state {
                MpcNodeState::Stopped(setup) => {
                    setup.reset_mpc_state()?;
                    MpcNodeState::Running(setup.start()?)
                }
                MpcNodeState::Running(node) => {
                    tracing::warn!(node = idx, "node already running");
                    MpcNodeState::Running(node)
                }
            };
            self.nodes.insert(idx, new_state);
        }

        // Wait for all restarted nodes to be healthy.
        for &idx in indices {
            self.wait_for_node_healthy(idx).await?;
        }
        Ok(())
    }

    pub fn kill_all(&mut self) -> anyhow::Result<()> {
        let indices: Vec<usize> = (0..self.nodes.len()).collect();
        self.kill_nodes(&indices)
    }

    pub async fn get_contract_state(&self) -> anyhow::Result<ProtocolContractState> {
        Ok(self.mpc_contract_handle.state().await?.value)
    }

    pub async fn wait_for_state(
        &self,
        timeout: Duration,
        predicate: impl Fn(&ProtocolContractState) -> bool + Send,
    ) -> anyhow::Result<ProtocolContractState> {
        wait_for_contract_state(&self.state_subscription, timeout, predicate).await
    }

    pub async fn wait_for_migration_info(
        &self,
        timeout: Duration,
        predicate: impl Fn(&MigrationInfo) -> bool + Send,
    ) -> anyhow::Result<MigrationInfo> {
        let observed = self
            .migration_info_subscription
            .get_or_init(|| self.mpc_contract_handle.migration_info().subscribe())
            .await
            .clone()
            .wait_for(timeout, predicate)
            .await?;
        Ok(observed.value)
    }

    /// Wait until the node at `idx` responds with HTTP 200 on its `/health` endpoint.
    /// Returns an error if the node is not running or does not become healthy within 120 seconds.
    ///
    /// Only verifies the web server is bound; for full readiness (e.g. after
    /// kill+restart), pair with `common::wait_for_node_indexer_height_above`.
    /// See issue #3366.
    pub async fn wait_for_node_healthy(&self, idx: usize) -> anyhow::Result<()> {
        let node = match &self.nodes[idx] {
            MpcNodeState::Running(n) => n,
            _ => anyhow::bail!("node {idx} is not running"),
        };
        let client = reqwest::Client::new();
        let url = format!("http://{}/health", node.web_address());
        (|| async {
            let ok = matches!(client.get(&url).send().await, Ok(r) if r.status() == 200);
            anyhow::ensure!(ok, "not yet healthy");
            tracing::info!(node = idx, "node is healthy");
            Ok(())
        })
        // 120s deadline: 120_000ms / 500ms = 240 attempts
        .retry(
            ConstantBuilder::default()
                .with_delay(POLL_INTERVAL)
                .with_max_times(240),
        )
        .await
        .with_context(|| format!("node {idx} did not become healthy within 120s"))
    }

    /// Vote to add domains and wait until the contract returns to the
    /// [`Running`](ProtocolContractState::Running)
    /// state (i.e. key generation has completed for all new domains).
    /// Use `start_add_domains` to stop waiting once
    /// [`Initializing`](ProtocolContractState::Initializing) is entered.
    pub async fn add_domains_and_wait(&self, domains: Vec<DomainConfig>) -> anyhow::Result<()> {
        self.start_add_domains(domains).await?;

        self.wait_for_state(CLUSTER_WAIT_TIMEOUT, |s| {
            matches!(s, ProtocolContractState::Running(_))
        })
        .await?;
        Ok(())
    }

    /// Vote to add domains and wait only until the contract enters the
    /// [`Initializing`](ProtocolContractState::Initializing) state. Does NOT wait for key generation to complete —
    /// use `add_domains_and_wait` for the full flow.
    pub async fn start_add_domains(&self, domains: Vec<DomainConfig>) -> anyhow::Result<()> {
        let votes: Vec<_> = self
            .nodes
            .iter()
            .zip(self.node_keys.iter())
            .enumerate()
            .filter(|(_, (node, _))| matches!(node, MpcNodeState::Running(_)))
            .map(|(i, (node, key))| {
                let account = node.account_id().clone();
                let client = self.blockchain.client_for(node.account_id(), key);
                let domains = domains.clone();
                async move {
                    client
                        .call_mpc(self.contract_id())
                        .vote_add_domains(domains)
                        .await
                        .with_context(|| format!("node {i} ({account}) failed to vote_add_domains"))
                }
            })
            .collect();

        futures::future::try_join_all(votes).await?;

        self.wait_for_state(VOTE_KEY_EVENT_TIMEOUT, |s| {
            matches!(s, ProtocolContractState::Initializing(_))
        })
        .await?;
        Ok(())
    }

    /// Vote to cancel an in-progress keygen from a specific node.
    /// Returns the execution outcome so callers can check success/failure.
    pub async fn vote_cancel_keygen_from(
        &self,
        node_index: usize,
        next_domain_id: DomainId,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .vote_cancel_keygen(next_domain_id)
            .await
            .with_context(|| format!("node {node_index} failed to send cancel keygen vote"))
    }

    /// Vote for resharing and wait until the contract enters Resharing state.
    /// Does NOT wait for resharing to complete — use `start_resharing_and_wait`.
    pub async fn start_resharing(
        &self,
        new_participants: &[usize],
        new_threshold: usize,
    ) -> anyhow::Result<()> {
        self.wait_for_participant_attestations(new_participants)
            .await?;

        let state = self.get_contract_state().await?;
        let (prospective_epoch_id, current_parameters) = match &state {
            ProtocolContractState::Running(r) => {
                let base = r
                    .previously_cancelled_resharing_epoch_id
                    .unwrap_or(r.keyset.epoch_id);
                (EpochId(base.0 + 1), &r.parameters)
            }
            _ => anyhow::bail!("cannot reshare: contract not in Running state"),
        };

        let participants = build_participants_from_nodes(
            new_participants,
            &self.nodes,
            &current_parameters.participants,
        );
        let proposal = ProposedGovernanceThresholdParameters {
            parameters: GovernanceThresholdParameters {
                threshold: GovernanceThreshold(new_threshold as u64),
                participants,
            },
            per_domain_thresholds: std::collections::BTreeMap::new(),
        };

        tracing::info!(?prospective_epoch_id, new_threshold, "voting for resharing");
        self.vote_resharing(current_parameters, prospective_epoch_id, proposal)
            .await?;

        self.wait_for_state(VOTE_KEY_EVENT_TIMEOUT, |s| {
            matches!(s, ProtocolContractState::Resharing(_))
        })
        .await?;
        Ok(())
    }

    /// Full resharing: vote, wait for Resharing, then wait for Running.
    pub async fn start_resharing_and_wait(
        &self,
        new_participants: &[usize],
        new_threshold: usize,
    ) -> anyhow::Result<()> {
        self.start_resharing(new_participants, new_threshold)
            .await?;
        self.wait_for_state(CLUSTER_WAIT_TIMEOUT, |s| {
            matches!(s, ProtocolContractState::Running(_))
        })
        .await?;
        Ok(())
    }

    /// Poll until all proposed participants have TEE attestations on-chain.
    async fn wait_for_participant_attestations(
        &self,
        node_indices: &[usize],
    ) -> anyhow::Result<()> {
        let required: Vec<&AccountId> = node_indices
            .iter()
            .map(|&idx| self.nodes[idx].account_id())
            .collect();
        self.mpc_contract_handle
            .get_tee_accounts()
            .subscribe()
            .await
            .wait_for(PARTICIPANT_ATTESTATIONS_TIMEOUT, |tee_accounts| {
                let have: HashSet<&AccountId> =
                    tee_accounts.iter().map(|node| &node.account_id).collect();
                required.iter().all(|a| have.contains(a))
            })
            .await
            .with_context(|| {
                format!("not all proposed participants have TEE attestations (need: {required:?})")
            })?;
        Ok(())
    }

    /// Vote for resharing from the first running current participants, as many
    /// as the governance threshold. The contract accepts the proposal at the
    /// threshold, and only current participants can vote.
    async fn vote_resharing(
        &self,
        current_parameters: &GovernanceThresholdParameters,
        prospective_epoch_id: EpochId,
        proposal: ProposedGovernanceThresholdParameters,
    ) -> anyhow::Result<()> {
        let current_accounts: HashSet<&AccountId> = current_parameters
            .participants
            .participants
            .iter()
            .map(|(a, _, _)| a)
            .collect();
        let threshold = usize::try_from(current_parameters.threshold.0)?;
        let voters = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| {
                matches!(node, MpcNodeState::Running(_))
                    && current_accounts.contains(node.account_id())
            })
            .map(|(i, _)| i)
            .take(threshold);

        for i in voters {
            let outcome = self
                .operator_client_for(i)
                .call_mpc(self.contract_id())
                .vote_new_parameters(prospective_epoch_id, proposal.clone())
                .await
                .with_context(|| format!("node {i} failed to send resharing vote"))?;
            if !outcome.is_success() {
                tracing::warn!(
                    node = i,
                    failure = ?outcome.failure_message(),
                    "resharing vote failed"
                );
            } else {
                tracing::debug!(node = i, "resharing vote succeeded");
            }
        }
        Ok(())
    }

    /// Vote to cancel an active resharing from a specific node.
    /// Returns the execution outcome so callers can check success/failure.
    pub async fn vote_cancel_resharing_from(
        &self,
        node_index: usize,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .vote_cancel_resharing()
            .await
            .with_context(|| format!("node {node_index} failed to send cancel resharing vote"))
    }

    pub async fn get_metric_all_nodes(&self, name: &str) -> anyhow::Result<Vec<Option<i64>>> {
        let mut results = Vec::new();
        for node in &self.nodes {
            match node {
                MpcNodeState::Running(n) => results.push(n.get_metric(name).await?),
                MpcNodeState::Stopped(_) => results.push(None),
            }
        }
        Ok(results)
    }

    pub async fn wait_for_metric_all_nodes(
        &self,
        name: &str,
        predicate: impl Fn(i64) -> bool,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let all: Vec<usize> = (0..self.nodes.len()).collect();
        self.wait_for_metric_on_nodes(&all, name, predicate, timeout)
            .await
    }

    /// Polls until `predicate` holds for the metric on every node in `node_indices`.
    pub async fn wait_for_metric_on_nodes(
        &self,
        node_indices: &[usize],
        name: &str,
        predicate: impl Fn(i64) -> bool,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let max_times = (timeout.as_millis() / POLL_INTERVAL.as_millis()) as usize;
        (|| async {
            let values = self.get_metric_all_nodes(name).await?;
            anyhow::ensure!(
                node_indices.iter().all(|&index| {
                    values
                        .get(index)
                        .copied()
                        .flatten()
                        .is_some_and(&predicate)
                }),
                "metric {name} predicate not satisfied on nodes {node_indices:?} (values: {values:?})"
            );
            Ok(())
        })
        .retry(
            ConstantBuilder::default()
                .with_delay(POLL_INTERVAL)
                .with_max_times(max_times),
        )
        .await
        .with_context(|| {
            format!(
                "metric {name} predicate not satisfied within {}s",
                timeout.as_secs()
            )
        })
    }

    pub fn wipe_db(&self, indices: &[usize]) -> anyhow::Result<()> {
        for &idx in indices {
            match &self.nodes[idx] {
                MpcNodeState::Stopped(setup) => setup.wipe_db()?,
                MpcNodeState::Running(_) => anyhow::bail!("cannot wipe DB for running node {idx}"),
            }
        }
        Ok(())
    }

    /// Makes stopped nodes show their peers invalid evidence from their next start on.
    pub fn invalidate_evidence(&self, indices: &[usize]) -> anyhow::Result<()> {
        for &idx in indices {
            match &self.nodes[idx] {
                MpcNodeState::Stopped(setup) => setup.invalidate_evidence()?,
                MpcNodeState::Running(_) => {
                    anyhow::bail!("cannot invalidate the evidence of running node {idx}")
                }
            }
        }
        Ok(())
    }

    pub fn set_block_ingestion(&self, indices: &[usize], active: bool) -> anyhow::Result<()> {
        for &idx in indices {
            match &self.nodes[idx] {
                MpcNodeState::Running(node) => node.set_block_ingestion(active)?,
                MpcNodeState::Stopped(_) => {
                    anyhow::bail!("cannot set block ingestion for stopped node {idx}")
                }
            }
        }
        Ok(())
    }

    pub fn client_for(
        &self,
        account_id: &AccountId,
    ) -> anyhow::Result<NearKitCaller<SigningNear<ExecutedOptimistic>>> {
        let key = self
            .user_accounts
            .get(account_id)
            .or_else(|| {
                self.nodes
                    .iter()
                    .zip(self.node_keys.iter())
                    .find(|(node, _)| node.account_id() == account_id)
                    .map(|(_, key)| key)
            })
            .with_context(|| format!("unknown account: {account_id}"))?;
        Ok(self.blockchain.client_for(account_id, key))
    }

    pub fn contract_handle(
        &self,
        account_id: &AccountId,
    ) -> MpcContractHandle<NearKitCaller<SigningNear<ExecutedOptimistic>>> {
        self.client_for(account_id)
            .unwrap()
            .call_mpc(self.contract_id())
    }

    pub fn default_user_account(&self) -> &AccountId {
        self.user_accounts
            .keys()
            .next()
            .expect("cluster should have at least one user account")
    }

    /// Send a sign request from the given user account and return the outcome.
    pub async fn send_sign_request(
        &self,
        domain_id: DomainId,
        payload: Payload,
        account_id: &AccountId,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.contract_handle(account_id)
            .sign(SignRequestArgs::new("test".to_string(), payload, domain_id))
            .await
            .context("failed to send sign request")
    }

    /// Send a CKD (Confidential Key Derivation) request from the given user account.
    pub async fn send_ckd_request(
        &self,
        domain_id: DomainId,
        app_public_key: CKDAppPublicKey,
        account_id: &AccountId,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.contract_handle(account_id)
            .request_app_private_key(CKDRequestArgs::new(
                "test".to_string(),
                app_public_key,
                domain_id,
            ))
            .await
            .context("failed to send CKD request")
    }

    /// Build a [`NearKitCaller`] for the operator key of the given node.
    pub fn operator_client_for(
        &self,
        node_index: usize,
    ) -> NearKitCaller<SigningNear<ExecutedOptimistic>> {
        let node = &self.nodes[node_index];
        self.blockchain
            .client_for(node.account_id(), &self.operator_keys[node_index])
    }

    /// The node keeps running — indexing, participating in computations,
    /// leading requests — but every transaction it submits from now on is
    /// rejected on chain.
    pub async fn delete_node_signer_key(&self, node_index: usize) -> anyhow::Result<()> {
        self.blockchain
            .delete_access_key(
                self.nodes[node_index].account_id(),
                &self.operator_keys[node_index],
                self.node_keys[node_index].to_near_public_key(),
            )
            .await
    }

    /// Register backup service info for a node.
    pub async fn register_backup_service(
        &self,
        node_index: usize,
        backup_service_info: BackupServiceInfo,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .register_backup_service(backup_service_info)
            .await
            .context("failed to register backup service")
    }

    pub async fn view_allowed_foreign_chain_providers(
        &self,
    ) -> anyhow::Result<BTreeMap<ForeignChain, ChainEntry>> {
        Ok(self
            .mpc_contract_handle
            .allowed_foreign_chain_providers()
            .await?
            .value)
    }

    pub async fn foreign_chains_registrations(&self) -> anyhow::Result<ForeignChainsConfigs> {
        Ok(self
            .mpc_contract_handle
            .get_foreign_chains_configs()
            .await?
            .value)
    }

    /// Polls until the registered per-node configs equal `expected`.
    pub async fn wait_for_foreign_chains_registrations(
        &self,
        expected: &ForeignChainsConfigs,
    ) -> anyhow::Result<()> {
        self.mpc_contract_handle
            .get_foreign_chains_configs()
            .subscribe()
            .await
            .wait_for(CLUSTER_WAIT_TIMEOUT, |registrations| {
                registrations == expected
            })
            .await
            .with_context(|| format!("registrations did not reach {expected:?}"))?;
        Ok(())
    }

    /// Polls until the available-chains view equals `expected`.
    pub async fn wait_for_available_foreign_chains(
        &self,
        expected: &BTreeSet<ForeignChain>,
    ) -> anyhow::Result<()> {
        self.mpc_contract_handle
            .get_available_foreign_chains()
            .subscribe()
            .await
            .wait_for(CLUSTER_WAIT_TIMEOUT, |available| **available == *expected)
            .await
            .with_context(|| format!("available chains did not reach {expected:?}"))?;
        Ok(())
    }

    pub async fn whitelist_foreign_chains(
        &self,
        participant_indices: &[usize],
        chains: &BTreeMap<ForeignChain, ChainEntry>,
    ) -> anyhow::Result<()> {
        if chains.is_empty() {
            return Ok(());
        }

        let batch: NonEmptyBTreeMap<ForeignChain, ChainEntry> =
            chains.clone().try_into().expect("non-empty: checked above");

        for &idx in participant_indices {
            let outcome = self
                .operator_client_for(idx)
                .call_mpc(self.contract_id())
                .vote_update_foreign_chain_providers(batch.clone())
                .await
                .with_context(|| {
                    format!("vote_update_foreign_chain_providers from node {idx} failed")
                })?;
            anyhow::ensure!(
                outcome.is_success(),
                "vote_update_foreign_chain_providers from node {idx} failed: {:?}",
                outcome.failure_message()
            );
        }
        Ok(())
    }

    /// Prepay one attestation-storage grant for a specific node's account, paid by its operator.
    pub async fn prepay_attestation_grant(&self, node_index: usize) -> anyhow::Result<()> {
        let fee = attestation_storage_fee(&self.mpc_contract_handle).await?;
        let account_id = self.nodes[node_index].account_id().clone();
        let outcome = self
            .operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .prepay_attestation_storage(account_id, 1, fee)
            .await
            .context("failed to prepay attestation storage")?;
        anyhow::ensure!(
            outcome.is_success(),
            "prepay for node {node_index} failed: {:?}",
            outcome.failure_message()
        );
        Ok(())
    }

    /// Submit an attestation for a TLS key from a specific node's account, signed with its
    /// operator key.
    pub async fn submit_participant_info(
        &self,
        node_index: usize,
        attestation: Attestation,
        tls_public_key: Ed25519PublicKey,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .submit_participant_info(attestation, tls_public_key)
            .await
            .context("failed to submit participant info")
    }

    /// Start node migration for a specific node.
    pub async fn start_node_migration(
        &self,
        node_index: usize,
        destination_node_info: DestinationNodeInfo,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .start_node_migration(destination_node_info)
            .await
            .context("failed to start node migration")
    }

    /// Cancel a previously started node migration for a specific node.
    pub async fn cancel_node_migration(
        &self,
        node_index: usize,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .cancel_node_migration()
            .await
            .context("failed to cancel node migration")
    }

    /// Update the registered URL of a specific node, called from that node's own operator account.
    pub async fn update_participant_url(
        &self,
        node_index: usize,
        url: ParticipantUrl,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        self.operator_client_for(node_index)
            .call_mpc(self.contract_id())
            .update_participant_url(url)
            .await
            .context("failed to update participant url")
    }

    /// Send a verify_foreign_transaction request from the default user account.
    pub async fn send_verify_foreign_transaction(
        &self,
        request: &near_mpc_contract_interface::types::VerifyForeignTransactionRequestArgs,
    ) -> anyhow::Result<near_kit::rpc::FinalExecutionOutcome> {
        let user = self.default_user_account().clone();
        self.contract_handle(&user)
            .verify_foreign_transaction(request.clone())
            .await
            .context("failed to send verify_foreign_transaction request")
    }

    /// Vote a contract code update in through the update API of the production binary the
    /// cluster runs, then submit the code once `vote_contract_update` reports the threshold
    /// reached. Pair with [`Self::ensure_deployed_code`]: the deploy and `migrate()` promise
    /// runs asynchronously, and a panicking `migrate` rolls the deploy back without failing
    /// the submission.
    pub async fn vote_and_submit_contract_update(&self, new_wasm: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.nodes.is_empty(),
            "cannot submit contract update with no nodes"
        );

        let update = Update::Code(new_wasm.to_vec());
        let update_hash = near_mpc_sdk::update::hash(&update);
        let mut approved = false;
        for (i, node) in self.nodes.iter().enumerate() {
            let vote_outcome = self
                .contract_handle(node.account_id())
                .vote_contract_update(update_hash.clone())
                .await
                .with_context(|| format!("node {i} failed to call vote_contract_update"))?;
            anyhow::ensure!(
                vote_outcome.is_success(),
                "vote_contract_update from node {i} failed: {:?}",
                vote_outcome.failure_message()
            );
            approved = vote_outcome
                .json()
                .with_context(|| format!("vote_contract_update from node {i} returned non-bool"))?;
            if approved {
                anyhow::ensure!(
                    i + 1 == self.threshold,
                    "expected exactly {} votes to approve update, got {}",
                    self.threshold,
                    i + 1,
                );
                tracing::info!(votes = i + 1, "contract code update vote threshold reached");
                break;
            }
        }
        anyhow::ensure!(
            approved,
            "contract code update was not approved after votes from every node"
        );

        let proposer_account = self
            .nodes
            .get(PROPOSER_NODE_INDEX)
            .expect("need at least one node")
            .account_id();
        let outcome = self
            .contract_handle(proposer_account)
            .submit_contract_update(update)
            .await
            .context("failed to call submit_contract_update")?;
        anyhow::ensure!(
            outcome.is_success(),
            "submit_contract_update failed: {:?}",
            outcome.failure_message()
        );
        Ok(())
    }

    /// Wait until the deployed contract code hash matches `sha256(expected_wasm)`.
    pub async fn ensure_deployed_code(&self, expected_wasm: &[u8]) -> anyhow::Result<()> {
        let expected = near_kit::CryptoHash::hash(expected_wasm);
        let deadline = tokio::time::Instant::now() + CONTRACT_DEPLOY_TIMEOUT;
        loop {
            let deployed = self.contract.code_hash().await?;
            if deployed == expected {
                tracing::info!(
                    code_hash = %hex::encode(deployed.as_bytes()),
                    "deployed code matches expected WASM",
                );
                return Ok(());
            }
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "deployed code hash {} does not match expected {} — `migrate` likely panicked \
                 and the deploy was rolled back",
                hex::encode(deployed.as_bytes()),
                hex::encode(expected.as_bytes()),
            );
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

impl Drop for MpcCluster {
    fn drop(&mut self) {
        if let Err(e) = self.kill_all() {
            tracing::error!(error = %e, "failed to kill all nodes during drop");
        }
    }
}

/// A node that is either running or stopped (killed).
pub enum MpcNodeState {
    Running(MpcNode),
    Stopped(MpcNodeSetup),
}

impl MpcNodeState {
    pub fn account_id(&self) -> &AccountId {
        match self {
            MpcNodeState::Running(n) => n.setup().account_id(),
            MpcNodeState::Stopped(s) => s.account_id(),
        }
    }

    pub fn p2p_public_key(&self) -> Ed25519PublicKey {
        match self {
            MpcNodeState::Running(n) => n.setup().p2p_public_key(),
            MpcNodeState::Stopped(s) => s.p2p_public_key(),
        }
    }

    pub fn p2p_url(&self) -> ParticipantUrl {
        match self {
            MpcNodeState::Running(n) => n.setup().p2p_url(),
            MpcNodeState::Stopped(s) => s.p2p_url(),
        }
    }

    pub fn p2p_public_key_str(&self) -> String {
        String::from(&self.p2p_public_key())
    }

    pub fn backup_encryption_key_hex(&self) -> &str {
        match self {
            MpcNodeState::Running(n) => n.setup().backup_encryption_key_hex(),
            MpcNodeState::Stopped(s) => s.backup_encryption_key_hex(),
        }
    }

    pub fn near_signer_public_key(&self) -> Ed25519PublicKey {
        match self {
            MpcNodeState::Running(n) => n.setup().near_signer_public_key(),
            MpcNodeState::Stopped(s) => s.near_signer_public_key(),
        }
    }
}

fn generate_signing_keys(
    num_nodes: u64,
) -> (
    Vec<SigningKey>,
    Vec<SigningKey>,
    Vec<SigningKey>,
    Vec<SigningKey>,
) {
    let mut node_keys = Vec::new();
    let mut near_keys = Vec::new();
    let mut p2p_keys = Vec::new();
    let mut operator_keys = Vec::new();
    for i in 0..num_nodes {
        let near_key = generate_deterministic_key(KEY_SEED_NEAR_SIGNER + i);
        let p2p_key = generate_deterministic_key(KEY_SEED_P2P + i);
        let operator_key = generate_deterministic_key(KEY_SEED_OPERATOR + i);
        node_keys.push(near_key.clone());
        near_keys.push(near_key);
        p2p_keys.push(p2p_key);
        operator_keys.push(operator_key);
    }
    (node_keys, near_keys, p2p_keys, operator_keys)
}

async fn deploy_contract(
    blockchain: &NearBlockchain,
    contract_account: &AccountId,
    contract_key: &SigningKey,
    wasm: &[u8],
) -> anyhow::Result<DeployedContract> {
    tracing::info!(account = %contract_account, "deploying MPC contract");
    blockchain
        .create_account_and_deploy(contract_account, 1000, contract_key, wasm)
        .await
}

async fn create_node_accounts(
    blockchain: &NearBlockchain,
    near_keys: &[SigningKey],
    operator_keys: &[SigningKey],
) -> anyhow::Result<()> {
    for (i, (near_key, operator_key)) in near_keys.iter().zip(operator_keys).enumerate() {
        let account = node_account(i);
        tracing::info!(account = %account, "creating MPC node account");
        blockchain
            .create_account_with_keys(&account, 100, &[near_key.clone(), operator_key.clone()])
            .await?;
    }
    Ok(())
}

struct InitContractArgs {
    near_keys: Vec<SigningKey>,
    /// Grants to prepay for each node's account, by node index.
    attestation_grants: Vec<u32>,
    p2p_keys: Vec<SigningKey>,
    threshold: usize,
    participant_indices: Vec<usize>,
    init_format: ContractInitFormat,
    tee_verifier_account_id: ContractAccountId,
    genesis_hash: CryptoHash,
}

/// Prepays `attestation_grants[i]` attestation-storage grants for the account of node `i`.
///
/// For every node, not only the initial participants: a node joining in a later resharing
/// attests from its own process with a function-call key, which cannot attach a deposit, so
/// its grant has to exist before it ever submits.
async fn prepay_attestation_grants(
    blockchain: &NearBlockchain,
    contract: &DeployedContract,
    fee: NearToken,
    near_keys: &[SigningKey],
    attestation_grants: &[u32],
) -> anyhow::Result<()> {
    for (i, (near_key, &grants)) in near_keys.iter().zip(attestation_grants).enumerate() {
        let account = node_account(i);
        let deposit = NearToken::from_yoctonear(fee.as_yoctonear() * u128::from(grants));
        let outcome = blockchain
            .client_for(&account, near_key)
            .call_mpc(contract.account_id())
            .prepay_attestation_storage(account, grants, deposit)
            .await
            .with_context(|| format!("failed to prepay attestation storage for node {i}"))?;
        anyhow::ensure!(
            outcome.is_success(),
            "prepay for node {i} failed: {:?}",
            outcome.failure_message()
        );
    }

    Ok(())
}

async fn attestation_storage_fee(
    mpc_contract_handle: &MpcContractHandle<NearKitCaller<SigningNear<ExecutedOptimistic>>>,
) -> anyhow::Result<NearToken> {
    let config = mpc_contract_handle.config().await?.value;
    Ok(NearToken::from_millinear(u128::from(
        config.attestation_storage_fee_millinear,
    )))
}

async fn init_contract(
    blockchain: &NearBlockchain,
    contract: &DeployedContract,
    mpc_contract_handle: &MpcContractHandle<NearKitCaller<SigningNear<ExecutedOptimistic>>>,
    state_subscription: &Subscription<ProtocolContractState, NearKitViewError>,
    ports: &TestPorts,
    args: InitContractArgs,
) -> anyhow::Result<()> {
    let InitContractArgs {
        near_keys,
        attestation_grants,
        p2p_keys,
        threshold,
        participant_indices,
        init_format,
        tee_verifier_account_id,
        genesis_hash,
    } = args;

    let participants = build_participants(&participant_indices, &p2p_keys, ports);
    let params = GovernanceThresholdParameters {
        threshold: GovernanceThreshold(threshold as u64),
        participants,
    };

    tracing::info!(
        threshold,
        num_participants = participant_indices.len(),
        ?init_format,
        "initializing contract"
    );
    let init_config = InitConfig {
        key_event_timeout_blocks: Some(KEY_EVENT_TIMEOUT_BLOCKS),
        ..InitConfig::default()
    };
    let outcome = match init_format {
        ContractInitFormat::Current => {
            mpc_contract_handle
                .init(
                    params,
                    tee_verifier_account_id,
                    GenesisHash::from(genesis_hash.0),
                    Some(init_config),
                )
                .await?
        }
    };
    anyhow::ensure!(
        outcome.is_success(),
        "init failed: {:?}",
        outcome.failure_message()
    );

    let fee = attestation_storage_fee(mpc_contract_handle).await?;
    prepay_attestation_grants(blockchain, contract, fee, &near_keys, &attestation_grants).await?;

    for &i in &participant_indices {
        let account = node_account(i);
        let pubkey =
            near_mpc_crypto_types::Ed25519PublicKey::from(p2p_keys[i].verifying_key().to_bytes());
        let outcome = blockchain
            .client_for(&account, &near_keys[i])
            .call_mpc(contract.account_id())
            .submit_participant_info(Attestation::Mock(MockAttestation::Valid), pubkey)
            .await
            .with_context(|| format!("failed to submit attestation for node {i}"))?;
        anyhow::ensure!(
            outcome.is_success(),
            "failed to submit attestation for node {i}: {:?}",
            outcome.failure_message()
        );
    }

    wait_for_contract_state(state_subscription, CONTRACT_INIT_TIMEOUT, |s| {
        matches!(s, ProtocolContractState::Running(_))
    })
    .await
    .context("contract did not reach Running state after init")?;
    Ok(())
}

/// Deploys the tee-verifier and votes it in from every participant. The vote is a no-op on
/// the current contract, which trusts the verifier from init, and configures it on production
/// builds that predate the init argument. Nodes submit mock attestations, which the contract
/// verifies without calling the verifier; the cross-contract flow is covered by the
/// mpc-contract sandbox tests.
async fn deploy_and_trust_tee_verifier(
    blockchain: &NearBlockchain,
    contract: &DeployedContract,
    verifier_wasm: &[u8],
    operator_keys: &[SigningKey],
    participant_indices: &[usize],
) -> anyhow::Result<()> {
    let verifier_account = tee_verifier_account();
    let verifier_key = generate_deterministic_key(KEY_SEED_TEE_VERIFIER);
    tracing::info!(account = %verifier_account, "deploying tee-verifier contract");
    // The verifier is stateless, so there is no initializer to call on deploy.
    blockchain
        .create_account_and_deploy(&verifier_account, 100, &verifier_key, verifier_wasm)
        .await?;

    // expected_code_hash commits every voter to the same audited WASM; the
    // contract only compares voters' hashes against each other, not against
    // the deployed bytes.
    let expected_code_hash =
        TeeVerifierCodeHash::new(*near_kit::CryptoHash::hash(verifier_wasm).as_bytes());
    for &i in participant_indices {
        let account = node_account(i);
        let client = blockchain.client_for(&account, &operator_keys[i]);
        let outcome = client
            .call_mpc(contract.account_id())
            .vote_tee_verifier_change(verifier_account.clone(), expected_code_hash)
            .await
            .with_context(|| format!("node {i} failed to vote for the tee-verifier"))?;
        anyhow::ensure!(
            outcome.is_success(),
            "node {i}'s tee-verifier vote failed: {:?}",
            outcome.failure_message()
        );
    }
    Ok(())
}

async fn add_initial_domains(
    blockchain: &NearBlockchain,
    contract: &DeployedContract,
    state_subscription: &Subscription<ProtocolContractState, NearKitViewError>,
    operator_keys: &[SigningKey],
    participant_indices: &[usize],
    domains: &[DomainConfig],
) -> anyhow::Result<()> {
    tracing::info!(count = domains.len(), "adding domains");

    for &i in participant_indices {
        let account = node_account(i);
        let client = blockchain.client_for(&account, &operator_keys[i]);
        let outcome = client
            .call_mpc(contract.account_id())
            .vote_add_domains(domains.to_vec())
            .await
            .with_context(|| format!("node {i} failed to vote add domains"))?;
        anyhow::ensure!(
            outcome.is_success(),
            "node {i} failed to vote add domains: {:?}",
            outcome.failure_message()
        );
    }

    wait_for_contract_state(state_subscription, VOTE_KEY_EVENT_TIMEOUT, |s| {
        matches!(s, ProtocolContractState::Initializing(_))
    })
    .await
    .context("contract did not reach Initializing state after domain addition")?;

    wait_for_contract_state(state_subscription, CLUSTER_WAIT_TIMEOUT, |s| {
        matches!(s, ProtocolContractState::Running(_))
    })
    .await
    .context("contract did not reach Running state after key generation")?;
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn start_mpc_nodes(
    config: &MpcClusterConfig,
    sandbox: &NearSandbox,
    near_keys: &[SigningKey],
    p2p_keys: &[SigningKey],
    contract_account: &AccountId,
    genesis_hash: CryptoHash,
    test_dir: &Path,
    ports: &TestPorts,
) -> anyhow::Result<Vec<MpcNodeState>> {
    let chain_id = sandbox.chain_id()?;
    let genesis_path = sandbox.genesis_path();
    let boot_nodes = sandbox.boot_nodes()?;

    let total_nodes = config.num_nodes + config.migration_targets.len();
    tracing::info!(
        count = total_nodes,
        participants = config.num_nodes,
        "starting MPC nodes"
    );
    let mut nodes = Vec::new();
    for i in 0..config.num_nodes {
        let binary_path = if config.binary_paths.len() == 1 {
            config.binary_paths[0].clone()
        } else {
            config.binary_paths[i].clone()
        };

        let foreign_chains_config = if config.foreign_chains.node_configs.is_empty() {
            Default::default()
        } else {
            config.foreign_chains.node_configs[i].clone()
        };

        let setup = MpcNodeSetup::new(MpcNodeSetupArgs {
            node_index: i,
            home_dir: test_dir.join(format!("node{i}")),
            binary_path,
            signer_account_id: node_account(i),
            p2p_signing_key: p2p_keys[i].clone(),
            near_signer_key: near_keys[i].clone(),
            ports: NodePorts::from_allocator(ports, i),
            mpc_contract_id: contract_account.clone(),
            triples_to_buffer: config.triples_to_buffer,
            chain_id: chain_id.clone(),
            near_genesis_path: genesis_path.clone(),
            near_genesis_hash: genesis_hash,
            near_boot_nodes: boot_nodes.clone(),
            foreign_chains_config,
            tls_trust_roots: config.tls_trust_roots.clone(),
        })?;
        nodes.push(MpcNodeState::Running(setup.start()?));
    }

    // Start migration target nodes alongside the participants so their
    // near-indexers sync from the same early point in the chain.
    for (i, &source_idx) in config.migration_targets.iter().enumerate() {
        let target_idx = config.num_nodes + i;
        let source = match &nodes[source_idx] {
            MpcNodeState::Running(n) => n.setup(),
            MpcNodeState::Stopped(s) => s,
        };
        let setup = MpcNodeSetup::new(MpcNodeSetupArgs {
            node_index: target_idx,
            home_dir: test_dir.join(format!("node{target_idx}")),
            binary_path: source.binary_path().to_path_buf(),
            signer_account_id: source.account_id().clone(),
            p2p_signing_key: generate_deterministic_key(KEY_SEED_MIGRATION_P2P + target_idx as u64),
            near_signer_key: source.near_signer_key().clone(),
            ports: NodePorts::from_allocator(ports, target_idx),
            mpc_contract_id: contract_account.clone(),
            triples_to_buffer: 10,
            chain_id: chain_id.clone(),
            near_genesis_path: genesis_path.clone(),
            near_genesis_hash: genesis_hash,
            near_boot_nodes: boot_nodes.clone(),
            foreign_chains_config: Default::default(),
            tls_trust_roots: config.tls_trust_roots.clone(),
        })?;
        nodes.push(MpcNodeState::Running(setup.start()?));
    }

    Ok(nodes)
}

/// Creates user accounts for test interactions under SANDBOX_ROOT_ACCOUNT.
async fn create_user_accounts(
    blockchain: &NearBlockchain,
    num_accounts: u64,
) -> anyhow::Result<HashMap<AccountId, SigningKey>> {
    let mut map = HashMap::new();
    for i in 0..num_accounts {
        let key = generate_deterministic_key(200 + i);
        let account: AccountId = format!("user{i}.{SANDBOX_ROOT_ACCOUNT}").parse()?;
        blockchain
            .create_account_with_keys(&account, 100, std::slice::from_ref(&key))
            .await?;
        map.insert(account, key);
    }
    Ok(map)
}

fn build_participants(
    indices: &[usize],
    p2p_keys: &[SigningKey],
    ports: &TestPorts,
) -> Participants {
    let mut list = Vec::new();
    for (participant_id, &i) in indices.iter().enumerate() {
        let account_id = node_account(i);
        let pubkey = near_mpc_crypto_types::Ed25519PublicKey::from(&p2p_keys[i].verifying_key());
        list.push((
            account_id,
            ParticipantId(participant_id as u32),
            ParticipantInfo {
                url: mpc_node::localhost_with_port(ports.p2p_port(i)),
                tls_public_key: pubkey,
            },
        ));
    }
    Participants {
        next_id: ParticipantId(indices.len() as u32),
        participants: list,
    }
}

/// Build a participant list for resharing, preserving existing IDs for nodes
/// that are already participants and assigning new IDs to newcomers.
fn build_participants_from_nodes(
    indices: &[usize],
    nodes: &[MpcNodeState],
    current: &Participants,
) -> Participants {
    let mut next_id = current.next_id;
    let mut list = Vec::new();
    for &node_idx in indices {
        let account: ContractAccountId = nodes[node_idx].account_id().clone();
        let id = current
            .participants
            .iter()
            .find(|(a, _, _)| *a == account)
            .map(|(_, id, _)| *id)
            .unwrap_or_else(|| {
                let id = next_id;
                next_id = ParticipantId(next_id.0 + 1);
                id
            });
        list.push((
            account,
            id,
            ParticipantInfo {
                url: nodes[node_idx].p2p_url(),
                tls_public_key: nodes[node_idx].p2p_public_key(),
            },
        ));
    }
    Participants {
        next_id,
        participants: list,
    }
}

fn generate_deterministic_key(seed: u64) -> SigningKey {
    let mut rng = StdRng::seed_from_u64(seed);
    SigningKey::generate(&mut rng)
}

/// Wait briefly and verify all running nodes haven't crashed.
async fn ensure_nodes_alive(nodes: &mut [MpcNodeState]) -> anyhow::Result<()> {
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (i, node) in nodes.iter_mut().enumerate() {
        if let MpcNodeState::Running(n) = node {
            anyhow::ensure!(
                !n.has_exited(),
                "mpc-node {i} exited early, check {} ({} holds its logs, {} any panic)",
                n.setup().home_dir().display(),
                crate::mpc_node::STDOUT_LOG,
                crate::mpc_node::STDERR_LOG
            );
        }
    }
    Ok(())
}

async fn wait_for_contract_state(
    state_subscription: &Subscription<ProtocolContractState, NearKitViewError>,
    timeout: Duration,
    predicate: impl Fn(&ProtocolContractState) -> bool + Send,
) -> anyhow::Result<ProtocolContractState> {
    let observed = state_subscription
        .clone()
        .wait_for(timeout, predicate)
        .await?;
    Ok(observed.value)
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::num::NonZeroU64;

    use mpc_node_config::foreign_chains::RpcProviderName;
    use mpc_node_config::foreign_chains::provider_identity::{
        ProviderWhitelistMatch, ProviderWhitelistMatches,
    };
    use mpc_node_config::{
        AuthConfig, ForeignChainConfig, ForeignChainProviderConfig, TokenConfig,
    };
    use rstest::rstest;

    fn token() -> TokenConfig {
        TokenConfig::Val {
            val: "secret".to_string(),
        }
    }

    fn config(providers: Vec<(&str, &str, AuthConfig)>) -> ForeignChainConfig {
        let providers: std::collections::BTreeMap<_, _> = providers
            .into_iter()
            .map(|(name, rpc_url, auth)| {
                (
                    RpcProviderName::from(name.to_string()),
                    ForeignChainProviderConfig {
                        rpc_url: rpc_url.to_string(),
                        auth,
                    },
                )
            })
            .collect();
        ForeignChainConfig {
            timeout_sec: NonZeroU64::new(30).unwrap(),
            max_retries: NonZeroU64::new(3).unwrap(),
            providers: providers.try_into().unwrap(),
            expected_network_fingerprint: None,
        }
    }

    #[rstest]
    #[case::none("http://127.0.0.1:1/", AuthConfig::None)]
    #[case::path("http://127.0.0.1:1/{api_key}", AuthConfig::Path { placeholder: "{api_key}".to_string(), token: token() })]
    #[case::path_followed_by_a_segment("http://127.0.0.1:1/v2/{api_key}/v1", AuthConfig::Path { placeholder: "{api_key}".to_string(), token: token() })]
    #[case::header("http://127.0.0.1:1/", AuthConfig::Header { name: "authorization".parse().unwrap(), scheme: Some("Bearer".to_string()), token: token() })]
    #[case::query("http://127.0.0.1:1/", AuthConfig::Query { name: "apikey".to_string(), token: token() })]
    fn chain_entry_matching__should_yield_an_entry_the_provider_conforms_to(
        #[case] rpc_url: &str,
        #[case] auth: AuthConfig,
    ) {
        // Given
        let config = config(vec![("mock", rpc_url, auth)]);

        // When
        let entry = super::chain_entry_matching(&config, 1);

        // Then
        let matches = ProviderWhitelistMatches::for_chain(&config, &entry);
        assert!(
            matches.iter().all(|(_, provider_match)| matches!(
                provider_match,
                ProviderWhitelistMatch::Conforming { .. }
            )),
            "{matches:?}"
        );
    }

    #[test]
    fn chain_entry_matching__should_match_only_the_first_of_two_providers_on_one_host() {
        // Given
        let config = config(vec![
            ("mock-0", "http://127.0.0.1:1/", AuthConfig::None),
            ("mock-1", "http://127.0.0.1:2/", AuthConfig::None),
        ]);

        // When
        let entry = super::chain_entry_matching(&config, 1);

        // Then
        let matches = ProviderWhitelistMatches::for_chain(&config, &entry);
        let kinds: Vec<(&str, bool)> = matches
            .iter()
            .map(|(name, provider_match)| {
                (
                    name.as_str(),
                    matches!(provider_match, ProviderWhitelistMatch::Conforming { .. }),
                )
            })
            .collect();
        assert_eq!(kinds, [("mock-0", true), ("mock-1", false)], "{matches:?}");
    }
}
