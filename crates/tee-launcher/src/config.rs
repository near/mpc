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
/// section, the contract id and its chain's genesis hash measured into the launcher compose, and
/// the home directory, so that the node always starts from the chain data already on the disk.
/// A `near_init` section, if the user config has one, also gets the chain id when that genesis
/// hash is mainnet's or testnet's.
/// Fails if the user config sets any of them to a different value, sets a URL for the node's
/// first start to download from, asks for a config download on any other chain, or gives
/// `near_init` as anything but a table. Equal values are accepted so that a user config written
/// for an older launcher keeps working.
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
    // Without `near_init` the node never runs nearcore's init. The node also reads it from an
    // array of its values, which names no key to check, so anything but a table is refused
    if let Some(near_init) = node_config.get("near_init").map(toml::Value::as_table) {
        let chain_id = chain_id_of(genesis_hash);
        // nearcore builds the URL it downloads the config from out of the chain id, which is the
        // user's unless the launcher sets it
        let config_download = chain_id.is_none().then_some("download_config");
        for key in DOWNLOAD_URL_KEYS.into_iter().chain(config_download) {
            if near_init.is_none_or(|near_init| near_init.contains_key(key)) {
                return Err(LauncherError::ReservedConfigKey(format!("near_init.{key}")));
            }
        }
        if let Some(chain_id) = chain_id {
            insert_reserved(
                &mut node_config,
                &["near_init"],
                "chain_id",
                chain_id.into(),
            )?;
        }
    }

    Ok(node_config)
}

/// The genesis hash tells the chain id only for mainnet and testnet.
fn chain_id_of(genesis_hash: &GenesisHash) -> Option<&'static str> {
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

    const RPC_CONFIG: &str = r#"near_init.download_config = "rpc""#;

    #[rstest]
    #[case::without_near_init(GenesisHash::MAINNET, "", "")]
    #[case::mainnet(GenesisHash::MAINNET, RPC_CONFIG, r#"near_init.chain_id = "mainnet""#)]
    #[case::testnet(GenesisHash::TESTNET, RPC_CONFIG, r#"near_init.chain_id = "testnet""#)]
    #[case::other_chain(other_chain(), "near_init.download_genesis = true", "")]
    #[case::chain_id_of_another_chain(other_chain(), r#"near_init.chain_id = "my-chain""#, "")]
    #[case::launcher_chain_id(GenesisHash::MAINNET, r#"near_init.chain_id = "mainnet""#, "")]
    fn intercept_node_config__should_add_the_reserved_keys_and_keep_the_user_config(
        #[case] genesis_hash: GenesisHash,
        #[case] near_init: &str,
        #[case] added_chain_id: &str,
    ) {
        // Given
        let user_config = format!(
            r#"
            port = 8080
            node.indexer.sync_mode = "Latest"
            {near_init}
            "#
        );
        let config: toml::Table = toml::from_str(&user_config).unwrap();

        // When
        let result = intercept_on_chain(config, &sample_tee_config(), &genesis_hash).unwrap();

        // Then
        let mut expected: toml::Table = toml::from_str(&format!(
            r#"
            {user_config}
            home_dir = "/data"
            node.indexer.mpc_contract_id = "v1.signer"
            node.indexer.genesis_hash = "{genesis_hash}"
            {added_chain_id}
            "#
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
        #[values(GenesisHash::MAINNET, other_chain())] genesis_hash: GenesisHash,
    ) {
        // Given
        let reserved_key = format!("near_init.{download_url}");
        let config: toml::Table =
            toml::from_str(&format!(r#"{reserved_key} = "https://example.com""#)).unwrap();

        // When
        let result = intercept_on_chain(config, &sample_tee_config(), &genesis_hash);

        // Then
        assert_matches!(result, Err(LauncherError::ReservedConfigKey(key)) if key == reserved_key);
    }

    #[test]
    fn intercept_node_config__should_reject_a_config_download_on_another_chain() {
        // Given
        let config: toml::Table = toml::from_str(RPC_CONFIG).unwrap();

        // When
        let result = intercept_on_chain(config, &sample_tee_config(), &other_chain());

        // Then
        assert_matches!(
            result,
            Err(LauncherError::ReservedConfigKey(key)) if key == "near_init.download_config"
        );
    }

    #[rstest]
    fn intercept_node_config__should_reject_a_near_init_that_is_not_a_table(
        #[values(r#"["my-chain"]"#, r#""sneaky""#)] near_init: &str,
        #[values(GenesisHash::MAINNET, other_chain())] genesis_hash: GenesisHash,
    ) {
        // Given
        let config: toml::Table = toml::from_str(&format!("near_init = {near_init}")).unwrap();

        // When
        let result = intercept_on_chain(config, &sample_tee_config(), &genesis_hash);

        // Then
        assert_matches!(
            result,
            Err(LauncherError::ReservedConfigKey(key)) if key == "near_init.download_config_url"
        );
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
