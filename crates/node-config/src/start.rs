use super::ConfigFile;
use crate::foreign_chains::RpcPreset;
use anyhow::Context;
use clap::ValueEnum;
use launcher_interface::types::PccsEndpointConfig;
use near_mpc_bounded_collections::NonEmptyVec;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;

/// Configuration for starting the MPC node. This is the canonical type used
/// by the run logic. Both `StartCmd` (CLI flags) and `StartWithConfigFileCmd`
/// (TOML file) convert into this type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartConfig {
    pub home_dir: PathBuf,
    /// Encryption keys and backup settings.
    pub secrets: SecretsStartConfig,
    /// TEE authority and image hash monitoring settings.
    pub tee: launcher_interface::types::TeeConfig,
    /// NEAR node initialization settings. Required for `start-with-config-file`
    /// so the node can self-initialize when `config.json` is absent.
    /// When using the legacy `start` command (behind `start.sh`), this is
    /// `None` because `start.sh` already ran `mpc-node init`.
    pub near_init: Option<NearInitConfig>,
    /// Node configuration (indexer, protocol parameters, etc.).
    pub node: ConfigFile,
    pub log: LogConfig,
    /// PCCS servers used to fetch TDX attestation collateral. Each entry
    /// is a URL plus an optional per-URL TLS trust override. Tried in
    /// order on every fetch; the first one to succeed wins, the rest are
    /// fallbacks. At least one entry is required. Defaults to Phala's
    /// PCCS if the field is omitted.
    ///
    /// Per-URL TLS trust override (the `tls = ...` part of each entry)
    /// lets an operator combine, for example, a self-signed local PCCS
    /// (`tls = { override = "insecure" }`) with public-CA fallbacks
    /// (`tls` omitted) in the same fallback chain.
    #[serde(default = "default_pccs_endpoints")]
    pub pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
}

fn ensure_rpc_preset_matches(
    rpc_preset: Option<RpcPreset>,
    chain_id: Option<&ChainId>,
) -> anyhow::Result<()> {
    if let (Some(preset), Some(chain_id)) = (rpc_preset, chain_id) {
        anyhow::ensure!(
            preset.supports(chain_id),
            "foreign_chains.rpc_preset `{preset}` is not supported for near_init.chain_id: `{chain_id}`"
        );
    }
    Ok(())
}

pub fn default_pccs_endpoints() -> NonEmptyVec<PccsEndpointConfig> {
    let url: url::Url = launcher_interface::DEFAULT_PCCS_URL
        .parse()
        .expect("default PCCS URL is valid");
    NonEmptyVec::try_from(vec![PccsEndpointConfig { url, tls: None }])
        .expect("single-element vec is non-empty")
}

impl StartConfig {
    pub fn from_toml_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let config: Self = toml::from_str(&content)
            .with_context(|| format!("failed to parse config file: {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.node
            .validate()
            .context("invalid node config in config file")?;
        ensure_rpc_preset_matches(
            self.node.foreign_chains.rpc_preset,
            self.near_init.as_ref().map(|near_init| &near_init.chain_id),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    pub format: LogFormat,
    /// Optional log filter directive (same syntax as `RUST_LOG`).
    /// Examples: `"info"`, `"mpc_node=debug,info"`, `"mpc_node::indexer=trace,warn"`
    /// Falls back to the `RUST_LOG` env var when not set.
    pub filter: Option<String>,
    /// Max log file
    #[serde(default = "default_max_log_files")]
    pub max_log_files: NonZeroUsize,
    /// Log files over HTTP on this address, none is disabled
    /// Not authenticated, meant for local address
    #[serde(default)]
    pub server_bind_address: Option<SocketAddr>,
}

pub fn default_max_log_files() -> NonZeroUsize {
    NonZeroUsize::new(336).unwrap_or(NonZeroUsize::MIN)
}

#[derive(Copy, Clone, Debug, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Plaintext logs
    Plain,
    /// JSON logs
    Json,
}

/// NEAR node initialization configuration. Controls how the NEAR node's
/// genesis and config files are bootstrapped when they don't yet exist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NearInitConfig {
    pub chain_id: ChainId,
    /// Comma-separated NEAR boot nodes.
    pub boot_nodes: Option<String>,
    /// Path to a local genesis file. When set the genesis is copied from this
    /// path instead of being downloaded. Typically used for localnet.
    pub genesis_path: Option<PathBuf>,
    /// Whether to download the NEAR config file. Defaults to `true` for
    /// non-localnet chains when not specified.
    pub download_config: Option<DownloadConfigType>,
    /// Whether to download the NEAR genesis file. Defaults to `true` for
    /// non-localnet chains when not specified.
    pub download_genesis: bool,
    /// Override the NEAR node RPC listen address (e.g. "0.0.0.0:3031").
    /// Useful when running multiple nodes on the same machine.
    pub rpc_addr: Option<SocketAddr>,
    /// Override the NEAR node network (indexer) listen address (e.g. "0.0.0.0:24568").
    /// Useful when running multiple nodes on the same machine.
    pub network_addr: Option<SocketAddr>,
    /// Override the public address advertised for Tier3 state-sync responses
    /// (e.g. "203.0.113.5:24567"). Required on multi-IP hosts where outbound
    /// source IP differs from the bound IP — auto-discovery picks the
    /// outbound IP and DSS times out. Patches into nearcore's
    /// `network.experimental.tier3_public_addr` config field.
    pub tier3_public_addr: Option<SocketAddr>,
}

/// Encryption keys needed at startup.
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretsStartConfig {
    /// Hex-encoded 16 byte AES key for local storage encryption.
    pub secret_store_key_hex: String,
    /// Hex-encoded 32 byte AES key for backup encryption.
    /// If not provided, a key is generated and written to disk.
    #[serde(default)]
    pub backup_encryption_key_hex: Option<String>,
}

impl std::fmt::Debug for SecretsStartConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretsStartConfig")
            .field("secret_store_key_hex", &"[REDACTED]")
            .field(
                "backup_encryption_key_hex",
                &self
                    .backup_encryption_key_hex
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// NEAR chain / network identifier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChainId {
    Mainnet,
    Testnet,
    #[serde(rename = "mpc-localnet")]
    Localnet,
    Sandbox,
    #[serde(untagged)]
    Custom(String),
}

impl ChainId {
    pub fn is_localnet(&self) -> bool {
        matches!(self, ChainId::Localnet | ChainId::Sandbox)
    }

    pub fn to_init_arg(&self) -> anyhow::Result<String> {
        let chain_id = self.to_string();
        // nearcore builds its download URLs out of the chain id
        anyhow::ensure!(!chain_id.is_empty(), "chain id is empty");
        anyhow::ensure!(
            chain_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
            "chain id `{chain_id}` has characters other than letters, digits, `-` and `_`"
        );
        Ok(chain_id)
    }
}

impl std::fmt::Display for ChainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainId::Mainnet => f.write_str("mainnet"),
            ChainId::Testnet => f.write_str("testnet"),
            ChainId::Localnet => f.write_str("mpc-localnet"),
            ChainId::Sandbox => f.write_str("sandbox"),
            ChainId::Custom(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DownloadConfigType {
    Validator,
    RPC,
    Archival,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use launcher_interface::types::PccsTlsTrust;
    use near_indexer_primitives::CryptoHash;
    use std::assert_matches;

    #[rstest::rstest]
    #[case::name("my_chain-1", true)]
    #[case::empty("", false)]
    #[case::dots("..", false)]
    #[case::parent_directory("../../my-bucket", false)]
    #[case::path("my/chain", false)]
    #[case::escaped("%2e%2e", false)]
    #[case::query("my-chain?", false)]
    fn to_init_arg__should_return_only_a_plain_chain_id(
        #[case] chain_id: &str,
        #[case] plain: bool,
    ) {
        // Given
        let chain_id = ChainId::Custom(chain_id.to_string());

        // When
        let init_arg = chain_id.to_init_arg();

        // Then
        assert_eq!(init_arg.ok(), plain.then(|| chain_id.to_string()));
    }

    #[rstest::rstest]
    #[case(Some(RpcPreset::Testnet), Some(ChainId::Testnet))]
    #[case(Some(RpcPreset::Mainnet), None)]
    #[case(None, Some(ChainId::Localnet))]
    fn ensure_rpc_preset_matches__should_accept_consistent_or_unknown_preset(
        #[case] rpc_preset: Option<RpcPreset>,
        #[case] chain_id: Option<ChainId>,
    ) {
        // When
        let result = ensure_rpc_preset_matches(rpc_preset, chain_id.as_ref());

        // Then
        result.expect("preset should be accepted");
    }

    #[test]
    fn ensure_rpc_preset_matches__should_reject_a_different_chain_id() {
        // Given
        let rpc_preset = Some(RpcPreset::Mainnet);
        let chain_id = ChainId::Testnet;

        // When
        let result = ensure_rpc_preset_matches(rpc_preset, Some(&chain_id));

        // Then
        assert_matches!(result, Err(_));
    }

    /// A single bare-URL entry (no `tls` override) parses as a one-element
    /// [`NonEmptyVec`] with default trust.
    #[test]
    fn pccs_endpoints__should_parse_single_bare_url_entry() {
        // Given
        #[derive(Debug, Deserialize)]
        struct Wrapper {
            #[serde(default = "default_pccs_endpoints")]
            pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
        }
        const URL: &str = "https://pccs.example.org/";
        let toml_input = format!(
            r#"
                [[pccs_endpoints]]
                url = "{URL}"
            "#
        );

        // When
        let parsed: Wrapper = toml::from_str(&toml_input).unwrap();
        let entries: Vec<PccsEndpointConfig> = parsed.pccs_endpoints.into_iter().collect();

        // Then
        let expected = vec![PccsEndpointConfig {
            url: URL.parse().unwrap(),
            tls: None,
        }];
        assert_eq!(entries, expected);
    }

    /// Multiple entries parse in order; entries with `tls` overrides are
    /// distinguishable from bare entries. Order matters: the fetch path
    /// tries each endpoint in the order the user wrote them.
    #[test]
    fn pccs_endpoints__should_preserve_order_with_mixed_tls_overrides() {
        // Given
        #[derive(Debug, Deserialize)]
        struct Wrapper {
            #[serde(default = "default_pccs_endpoints")]
            pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
        }
        let toml_input = r#"
            [[pccs_endpoints]]
            url = "https://localhost:8081/"
            tls = { override = "insecure" }

            [[pccs_endpoints]]
            url = "https://pccs.phala.network/"

            [[pccs_endpoints]]
            url = "https://api.trustedservices.intel.com/"
        "#;

        // When
        let parsed: Wrapper = toml::from_str(toml_input).unwrap();
        let entries: Vec<PccsEndpointConfig> = parsed.pccs_endpoints.into_iter().collect();

        // Then
        let expected = vec![
            PccsEndpointConfig {
                url: "https://localhost:8081/".parse().unwrap(),
                tls: Some(PccsTlsTrust::Insecure),
            },
            PccsEndpointConfig {
                url: "https://pccs.phala.network/".parse().unwrap(),
                tls: None,
            },
            PccsEndpointConfig {
                url: "https://api.trustedservices.intel.com/".parse().unwrap(),
                tls: None,
            },
        ];
        assert_eq!(entries, expected);
    }

    /// When the field is omitted altogether, the `#[serde(default)]` hook
    /// returns the Phala default as a single-element vec.
    #[test]
    fn pccs_endpoints__should_default_to_phala_when_omitted() {
        // Given
        #[derive(Debug, Deserialize)]
        struct Wrapper {
            #[serde(default = "default_pccs_endpoints")]
            pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
        }

        // When
        let parsed: Wrapper = toml::from_str("").unwrap();
        let entries: Vec<PccsEndpointConfig> = parsed.pccs_endpoints.into_iter().collect();

        // Then
        let expected = vec![PccsEndpointConfig {
            url: launcher_interface::DEFAULT_PCCS_URL.parse().unwrap(),
            tls: None,
        }];
        assert_eq!(entries, expected);
    }

    const START_CONFIG_TOML: &str = r#"
home_dir = "/data"

[secrets]
secret_store_key_hex = "00000000000000000000000000000000"

[tee]
image_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
latest_allowed_hash_file_path = "/data/latest_allowed_hash"

[tee.authority]
type = "local"

[log]
format = "plain"

[node]
my_near_account_id = "test.near"
web_ui = "127.0.0.1:8082"
migration_web_ui = "127.0.0.1:8078"

[node.indexer]
validate_genesis = false
sync_mode = "Latest"
mpc_contract_id = "mpc-contract.test.near"
finality = "optimistic"

[node.triple]
concurrency = 1
desired_triples_to_buffer = 1
timeout_sec = 60
parallel_triple_generation_stagger_time_sec = 1

[node.signature]
timeout_sec = 60

[node.ckd]
timeout_sec = 60
"#;

    #[test]
    fn start_config__should_ignore_retired_presignature_fields() {
        // Given
        let config_with_retired_fields = START_CONFIG_TOML.replace(
            "[node.signature]\ntimeout_sec = 60\n",
            "[node.presignature]\nconcurrency = 16\ndesired_presignatures_to_buffer = 8192\n\
             timeout_sec = 60\n\n[node.signature]\ntimeout_sec = 60\nonline_presign = false\n",
        );

        // When
        let config: StartConfig = toml::from_str(&config_with_retired_fields).unwrap();

        // Then
        let current: StartConfig = toml::from_str(START_CONFIG_TOML).unwrap();
        assert_eq!(config.node, current.node);
    }

    /// Helper: parse [`NearInitConfig`] from a TOML fragment that only sets
    /// `chain_id` and the field under test. Reduces noise in the address
    /// validation tests.
    fn parse_near_init_with_addr_field(field: &str, value: &str) -> Result<NearInitConfig, String> {
        let toml_input =
            format!("chain_id = \"testnet\"\ndownload_genesis = false\n{field} = \"{value}\"\n");
        toml::from_str(&toml_input).map_err(|e| e.to_string())
    }

    #[test]
    fn near_init_config__should_accept_valid_rpc_addr() {
        // Given a syntactically valid socket address
        // When
        let parsed = parse_near_init_with_addr_field("rpc_addr", "0.0.0.0:3031");

        // Then
        let parsed = parsed.expect("expected valid rpc_addr to parse");
        assert_eq!(parsed.rpc_addr, Some("0.0.0.0:3031".parse().unwrap()));
    }

    #[test]
    fn near_init_config__should_accept_valid_network_addr() {
        // Given
        let parsed = parse_near_init_with_addr_field("network_addr", "51.68.219.13:24567");

        // Then
        let parsed = parsed.expect("expected valid network_addr to parse");
        assert_eq!(
            parsed.network_addr,
            Some("51.68.219.13:24567".parse().unwrap())
        );
    }

    #[test]
    fn near_init_config__should_accept_valid_tier3_public_addr() {
        // Given
        let parsed = parse_near_init_with_addr_field("tier3_public_addr", "203.0.113.5:24567");

        // Then
        let parsed = parsed.expect("expected valid tier3_public_addr to parse");
        assert_eq!(
            parsed.tier3_public_addr,
            Some("203.0.113.5:24567".parse().unwrap())
        );
    }

    #[test]
    fn near_init_config__should_reject_addr_without_port() {
        // Given — common typo: IP only, no port
        let result = parse_near_init_with_addr_field("tier3_public_addr", "203.0.113.5");

        // Then — error should name the offending field
        let err = result.expect_err("expected parse to fail on missing port");
        assert!(
            err.contains("tier3_public_addr"),
            "error should name the offending field, got: {err}"
        );
    }

    #[test]
    fn near_init_config__should_reject_addr_with_non_numeric_port() {
        // Given
        let result = parse_near_init_with_addr_field("rpc_addr", "0.0.0.0:notaport");

        // Then
        let err = result.expect_err("expected parse to fail on non-numeric port");
        assert!(
            err.contains("rpc_addr"),
            "error should name the offending field, got: {err}"
        );
    }

    #[test]
    fn near_init_config__should_accept_missing_optional_addr_fields() {
        // Given — none of the optional address fields set
        let toml_input = "chain_id = \"testnet\"\ndownload_genesis = false\n";

        // When
        let parsed: NearInitConfig = toml::from_str(toml_input).expect("expected default to parse");

        // Then — all three address fields default to None
        assert_eq!(parsed.rpc_addr, None);
        assert_eq!(parsed.network_addr, None);
        assert_eq!(parsed.tier3_public_addr, None);
    }

    #[test]
    fn start_config__should_parse_operator_template_with_legacy_responder_fields() {
        // Given
        let user_config: toml::Table = toml::from_str(include_str!(
            "../../../deployment/cvm-deployment/user-config.toml"
        ))
        .unwrap();
        let mut mpc_node_config = user_config["mpc_node_config"].as_table().unwrap().clone();
        assert!(
            mpc_node_config["node"]
                .as_table()
                .unwrap()
                .contains_key("near_responder_account_id")
        );
        // Replace the operator placeholder, and inject the reserved keys like the launcher does
        mpc_node_config["near_init"]["tier3_public_addr"] = "203.0.113.1:24567".into();
        let tee: toml::Table = toml::from_str(&format!(
            r#"
            image_hash = "sha256:{}"
            latest_allowed_hash_file_path = "/tmp/hash"
            authority = {{ type = "local" }}
            "#,
            "0".repeat(64)
        ))
        .unwrap();
        mpc_node_config.insert("tee".into(), tee.into());
        mpc_node_config.insert("home_dir".into(), "/data".into());
        let genesis_hash = CryptoHash([1; 32]);
        let indexer = mpc_node_config["node"]["indexer"].as_table_mut().unwrap();
        indexer.insert("mpc_contract_id".into(), "v1.signer-prod.testnet".into());
        indexer.insert("genesis_hash".into(), genesis_hash.to_string().into());

        // When
        let config: StartConfig = mpc_node_config.try_into().unwrap();

        // Then
        config.validate().unwrap();
        assert_eq!(
            config.node.my_near_account_id.as_str(),
            "your-mpc-account.testnet"
        );
        assert_eq!(config.node.indexer.genesis_hash, Some(genesis_hash));
    }
}
