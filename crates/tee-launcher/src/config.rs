use launcher_interface::types::TeeConfig;
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;

use crate::{constants::MPC_HOME_DIR, error::LauncherError};

/// `near_init` keys that older MPC images read download URLs from.
const DOWNLOAD_URL_KEYS: [&str; 3] = [
    "download_config_url",
    "download_genesis_url",
    "download_genesis_records_url",
];

/// Inject the launcher-controlled keys into the user-provided MPC node config: the `tee`
/// section, the contract id and its chain's genesis hash measured into the launcher compose, the
/// chain id if that genesis hash is mainnet's or testnet's, and the home directory, so that the
/// node always starts from the chain data already on the disk.
/// Fails if the user config sets any of them to a different value, or sets a URL for the node's
/// first start to download from. Equal values are accepted so that a user config written for an
/// older launcher keeps working.
pub fn intercept_node_config(
    mut node_config: toml::Table,
    tee_config: &TeeConfig,
    mpc_contract_id: &AccountId,
    genesis_hash: &GenesisHash,
) -> Result<toml::Table, LauncherError> {
    insert_reserved(
        &mut node_config,
        &[],
        "tee",
        toml::Value::try_from(tee_config).expect("tee config serializes to TOML"),
    )?;
    insert_reserved(&mut node_config, &[], "home_dir", MPC_HOME_DIR.into())?;
    insert_reserved(
        &mut node_config,
        &["node", "indexer"],
        "mpc_contract_id",
        mpc_contract_id.as_str().into(),
    )?;
    insert_reserved(
        &mut node_config,
        &["node", "indexer"],
        "genesis_hash",
        genesis_hash.to_string().into(),
    )?;
    if let Some(chain_id) = chain_id(genesis_hash) {
        insert_reserved(
            &mut node_config,
            &["near_init"],
            "chain_id",
            chain_id.into(),
        )?;
    }
    let near_init = node_config.get("near_init");
    for key in DOWNLOAD_URL_KEYS {
        if near_init.is_some_and(|near_init| near_init.get(key).is_some()) {
            return Err(LauncherError::ReservedConfigKey(format!("near_init.{key}")));
        }
    }

    Ok(node_config)
}

/// The genesis hash tells the chain id only for mainnet and testnet.
fn chain_id(genesis_hash: &GenesisHash) -> Option<&'static str> {
    match *genesis_hash {
        GenesisHash::MAINNET => Some("mainnet"),
        GenesisHash::TESTNET => Some("testnet"),
        _ => None,
    }
}

fn insert_reserved(
    mut table: &mut toml::Table,
    parents: &[&str],
    key: &str,
    value: toml::Value,
) -> Result<(), LauncherError> {
    let reserved_key = || LauncherError::ReservedConfigKey([parents, &[key]].concat().join("."));
    for parent in parents {
        table = table
            .entry(*parent)
            .or_insert_with(|| toml::Table::new().into())
            .as_table_mut()
            .ok_or_else(reserved_key)?;
    }
    match table.entry(key) {
        toml::map::Entry::Vacant(vacant) => {
            vacant.insert(value);
            Ok(())
        }
        // TODO(#5225): reject equal values too once older launchers are no longer approved
        toml::map::Entry::Occupied(occupied) if *occupied.get() == value => Ok(()),
        toml::map::Entry::Occupied(_) => Err(reserved_key()),
    }
}

/// Validate a Docker image reference: `[registry[:port]/]name[:tag]`.
///
/// Checks structural validity beyond just safe characters:
/// - Must not be empty
/// - Must start with an alphanumeric character
/// - Must not end with `:`, `/`, or `.`
/// - Must not contain `//`, `::`, or `:.`
/// - Only allows `[a-zA-Z0-9._/:-]`
///
/// This prevents YAML injection when the value is interpolated into the
/// compose template, while also catching obviously malformed references.
pub fn validate_image_reference(image_ref: &str) -> Result<(), LauncherError> {
    let is_valid = !image_ref.is_empty()
        && image_ref.bytes().next().unwrap().is_ascii_alphanumeric()
        && image_ref.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'/'
                || b == b'-'
                || b == b'.'
                || b == b'_'
                || b == b':'
        })
        && !image_ref.ends_with(':')
        && !image_ref.ends_with('/')
        && !image_ref.ends_with('.')
        && !image_ref.contains("//")
        && !image_ref.contains("::")
        && !image_ref.contains(":.");
    if !is_valid {
        return Err(LauncherError::InvalidImageName(image_ref.to_string()));
    }
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use launcher_interface::types::{DockerSha256Digest, TeeAuthorityConfig, TeeConfig};
    use rstest::rstest;
    use std::assert_matches;

    use super::*;

    fn digest(hex_char: char) -> DockerSha256Digest {
        format!(
            "sha256:{}",
            std::iter::repeat_n(hex_char, 64).collect::<String>()
        )
        .parse()
        .unwrap()
    }

    fn sample_digest() -> DockerSha256Digest {
        digest('a')
    }

    fn sample_tee_config() -> TeeConfig {
        TeeConfig {
            authority: TeeAuthorityConfig::Dstack {
                dstack_endpoint: "/var/run/dstack.sock".into(),
            },
            image_hash: sample_digest(),
            latest_allowed_hash_file_path: "/mnt/shared/image-digest.bin".into(),
        }
    }

    fn intercept(
        config: toml::Table,
        tee_config: &TeeConfig,
    ) -> Result<toml::Table, LauncherError> {
        intercept_on_chain(config, tee_config, &GenesisHash::MAINNET)
    }

    fn intercept_on_chain(
        config: toml::Table,
        tee_config: &TeeConfig,
        genesis_hash: &GenesisHash,
    ) -> Result<toml::Table, LauncherError> {
        intercept_node_config(
            config,
            tee_config,
            &"v1.signer".parse().unwrap(),
            genesis_hash,
        )
    }

    fn other_chain() -> GenesisHash {
        [0; 32].into()
    }

    #[test]
    fn intercept_node_config__should_add_the_reserved_keys_and_keep_the_user_config() {
        // Given
        let config: toml::Table = toml::from_str(
            r#"
            port = 8080
            node.indexer.sync_mode = "Latest"
            "#,
        )
        .unwrap();

        // When
        let result = intercept(config, &sample_tee_config()).unwrap();

        // Then
        let mut expected: toml::Table = toml::from_str(&format!(
            r#"
            port = 8080
            home_dir = "/data"
            node.indexer.sync_mode = "Latest"
            node.indexer.mpc_contract_id = "v1.signer"
            node.indexer.genesis_hash = "{}"
            near_init.chain_id = "mainnet"
            "#,
            GenesisHash::MAINNET
        ))
        .unwrap();
        expected.insert(
            "tee".into(),
            toml::Value::try_from(sample_tee_config()).unwrap(),
        );
        assert_eq!(result, expected);
    }

    #[rstest]
    #[case::tee_table(r#"tee.type = "Local""#, "tee")]
    #[case::tee_value(r#"tee = "sneaky""#, "tee")]
    #[case::home_dir(r#"home_dir = "/tmp""#, "home_dir")]
    #[case::contract_id(
        r#"node.indexer.mpc_contract_id = "other.near""#,
        "node.indexer.mpc_contract_id"
    )]
    #[case::genesis_hash(r#"node.indexer.genesis_hash = "other""#, "node.indexer.genesis_hash")]
    #[case::non_table_parent(r#"node.indexer = "sneaky""#, "node.indexer.mpc_contract_id")]
    #[case::chain_id(r#"near_init.chain_id = "testnet""#, "near_init.chain_id")]
    #[case::non_table_near_init(r#"near_init = "sneaky""#, "near_init.chain_id")]
    fn intercept_node_config__should_reject_a_user_config_that_sets_a_reserved_key(
        #[case] user_config: &str,
        #[case] reserved_key: &str,
    ) {
        // Given
        let config: toml::Table = toml::from_str(user_config).unwrap();

        // When
        let result = intercept(config, &sample_tee_config());

        // Then
        assert_matches!(result, Err(LauncherError::ReservedConfigKey(key)) if key == reserved_key);
    }

    #[rstest]
    #[case::home_dir(r#"home_dir = "/data""#)]
    #[case::contract_id(r#"node.indexer.mpc_contract_id = "v1.signer""#)]
    #[case::chain_id(r#"near_init.chain_id = "mainnet""#)]
    fn intercept_node_config__should_accept_a_reserved_key_set_to_the_launcher_value(
        #[case] user_config: &str,
    ) {
        // Given
        let config: toml::Table = toml::from_str(user_config).unwrap();
        let tee_config = sample_tee_config();

        // When
        let result = intercept(config, &tee_config).unwrap();

        // Then
        let without_the_key = intercept(toml::Table::new(), &tee_config).unwrap();
        assert_eq!(result, without_the_key);
    }

    #[rstest]
    fn intercept_node_config__should_reject_a_user_config_that_sets_a_download_url(
        #[values(
            "download_config_url",
            "download_genesis_url",
            "download_genesis_records_url"
        )]
        download_url: &str,
    ) {
        // Given
        let reserved_key = format!("near_init.{download_url}");
        let config: toml::Table =
            toml::from_str(&format!(r#"{reserved_key} = "https://example.com""#)).unwrap();

        // When
        let result = intercept(config, &sample_tee_config());

        // Then
        assert_matches!(result, Err(LauncherError::ReservedConfigKey(key)) if key == reserved_key);
    }

    #[rstest]
    #[case::mainnet(GenesisHash::MAINNET, Some("mainnet"))]
    #[case::testnet(GenesisHash::TESTNET, Some("testnet"))]
    #[case::other_chain(other_chain(), None)]
    fn intercept_node_config__should_set_the_chain_id_of_mainnet_and_testnet_only(
        #[case] genesis_hash: GenesisHash,
        #[case] expected: Option<&str>,
    ) {
        // Given
        let config = toml::Table::new();

        // When
        let result = intercept_on_chain(config, &sample_tee_config(), &genesis_hash).unwrap();

        // Then
        let near_init = expected.map(|expected| toml::toml! { chain_id = expected }.into());
        assert_eq!(result.get("near_init"), near_init.as_ref());
    }

    #[test]
    fn intercept_node_config__should_keep_the_chain_id_of_another_chain() {
        // Given
        let config: toml::Table = toml::from_str(r#"near_init.chain_id = "my-chain""#).unwrap();

        // When
        let result = intercept_on_chain(config.clone(), &sample_tee_config(), &other_chain());

        // Then
        assert_eq!(result.unwrap()["near_init"], config["near_init"]);
    }

    #[test]
    fn intercept_config_dstack_tee_config_serializes_correctly() {
        // given
        let config = toml::Table::new();
        let tee = TeeConfig {
            authority: TeeAuthorityConfig::Dstack {
                dstack_endpoint: "/my/socket".into(),
            },
            image_hash: sample_digest(),
            latest_allowed_hash_file_path: "/mnt/shared/image-digest.bin".into(),
        };

        // when
        let result = intercept(config, &tee).unwrap();

        // then
        let tee_table = result["tee"].as_table().unwrap();
        let authority = tee_table["authority"].as_table().unwrap();
        assert_eq!(authority["dstack_endpoint"].as_str(), Some("/my/socket"));
    }

    #[test]
    fn intercept_config_local_tee_config_serializes_correctly() {
        // given
        let config = toml::Table::new();
        let tee = TeeConfig {
            authority: TeeAuthorityConfig::Local,
            image_hash: sample_digest(),
            latest_allowed_hash_file_path: "/mnt/shared/image-digest.bin".into(),
        };

        // when
        let result = intercept(config, &tee).unwrap();

        // then — Local variant is a unit variant; just verify the key exists
        assert!(result.contains_key("tee"));
        // re-serialize the whole thing to verify it round-trips
        let toml_str = toml::to_string(&result).unwrap();
        assert!(toml_str.contains("tee"));
    }

    #[test]
    fn intercept_config_image_config_contains_expected_fields() {
        // given
        let config = toml::Table::new();
        let tee = TeeConfig {
            authority: TeeAuthorityConfig::Dstack {
                dstack_endpoint: "/var/run/dstack.sock".into(),
            },
            image_hash: digest('b'),
            latest_allowed_hash_file_path: "/some/path".into(),
        };

        // when
        let result = intercept(config, &tee).unwrap();

        // then
        let tee_table = result["tee"].as_table().unwrap();
        assert!(tee_table["image_hash"].as_str().unwrap().contains("bbbb"));
        assert_eq!(
            tee_table["latest_allowed_hash_file_path"].as_str(),
            Some("/some/path")
        );
    }

    #[test]
    fn intercept_config_output_re_serializes_to_valid_toml() {
        // given
        let config: toml::Table = toml::from_str("port = 8080").unwrap();

        // when
        let result = intercept(config, &sample_tee_config()).unwrap();
        let toml_str = toml::to_string(&result).unwrap();

        // then — the output can be parsed back
        let reparsed: toml::Table = toml::from_str(&toml_str).unwrap();
        assert_eq!(reparsed, result);
    }

    // --- validate_image_reference: positive (valid references) ---

    #[test]
    fn valid_docker_hub_simple() {
        validate_image_reference("nearone/mpc-node").unwrap();
    }

    #[test]
    fn valid_docker_hub_with_tag() {
        validate_image_reference("nearone/mpc-node:3.8.1").unwrap();
    }

    #[test]
    fn valid_docker_hub_with_text_tag() {
        validate_image_reference("nearone/mpc-node:testnet-release").unwrap();
    }

    #[test]
    fn valid_ghcr() {
        validate_image_reference("ghcr.io/nearone/mpc-node").unwrap();
    }

    #[test]
    fn valid_ecr_public() {
        validate_image_reference("public.ecr.aws/myalias/mpc-node").unwrap();
    }

    #[test]
    fn valid_google_artifact_registry() {
        validate_image_reference("us-docker.pkg.dev/my-project/my-repo/mpc-node").unwrap();
    }

    #[test]
    fn valid_azure_acr() {
        validate_image_reference("myregistry.azurecr.io/mpc-node").unwrap();
    }

    #[test]
    fn valid_self_hosted_with_port() {
        validate_image_reference("registry.example.com:5000/myproject/mpc-node").unwrap();
    }

    #[test]
    fn valid_self_hosted_with_port_and_tag() {
        validate_image_reference("registry.example.com:5000/myproject/mpc-node:v1.0").unwrap();
    }

    #[test]
    fn valid_simple_name() {
        validate_image_reference("ubuntu").unwrap();
    }

    #[test]
    fn valid_library_image() {
        validate_image_reference("library/alpine").unwrap();
    }

    #[test]
    fn valid_deep_path() {
        validate_image_reference("ghcr.io/org/team/subproject/image").unwrap();
    }

    #[test]
    fn valid_underscore_in_name() {
        validate_image_reference("my_org/my_image").unwrap();
    }

    // --- validate_image_reference: negative (structurally invalid) ---

    #[test]
    fn rejects_empty() {
        assert_matches!(
            validate_image_reference(""),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_trailing_colon() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node:"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_trailing_slash() {
        assert_matches!(
            validate_image_reference("nearone/"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_trailing_dot() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node."),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_double_slash() {
        assert_matches!(
            validate_image_reference("nearone//mpc-node"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_double_colon() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node::tag"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_colon_dot() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node:.tag"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_starting_with_dot() {
        assert_matches!(
            validate_image_reference(".hidden/image"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_starting_with_slash() {
        assert_matches!(
            validate_image_reference("/nearone/mpc-node"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_starting_with_colon() {
        assert_matches!(
            validate_image_reference(":latest"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    // --- validate_image_reference: negative (malicious input) ---

    #[test]
    fn rejects_spaces() {
        assert_matches!(
            validate_image_reference("nearone/mpc node"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_newline_injection() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node\nevil: true"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_yaml_injection_quotes() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node\"; evil"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_shell_metacharacters() {
        assert_matches!(
            validate_image_reference("nearone/mpc-node; rm -rf /"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_backtick_injection() {
        assert_matches!(
            validate_image_reference("nearone/`whoami`"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_dollar_expansion() {
        assert_matches!(
            validate_image_reference("nearone/${USER}"),
            Err(LauncherError::InvalidImageName(_))
        );
    }

    #[test]
    fn rejects_backslash() {
        assert_matches!(
            validate_image_reference("nearone\\mpc-node"),
            Err(LauncherError::InvalidImageName(_))
        );
    }
}
