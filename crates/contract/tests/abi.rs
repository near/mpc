fn compile_project() -> (Vec<u8>, serde_json::Value) {
    compile_project_with_features("abi", "contract")
}

fn compile_project_with_features(
    features: &str,
    out_dir_name: &str,
) -> (Vec<u8>, serde_json::Value) {
    let project_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let out_dir = project_dir.join("../../target/near").join(out_dir_name);
    let to_utf8 = |p: std::path::PathBuf| {
        cargo_near_build::camino::Utf8PathBuf::from_path_buf(p).expect("path must be valid UTF-8")
    };

    let opts = cargo_near_build::BuildOpts {
        manifest_path: Some(to_utf8(project_dir.join("Cargo.toml"))),
        out_dir: Some(to_utf8(out_dir.clone())),
        features: Some(features.to_string()),
        profile: Some("release-contract".to_string()),
        ..Default::default()
    };

    let (wasm, abi_str) = test_utils::contract_build::build_contract(opts, |contract_path| {
        let wasm = std::fs::read(contract_path).unwrap();
        let abi_path = out_dir.join("mpc_contract_abi.json");
        (wasm, std::fs::read_to_string(abi_path).unwrap())
    });
    let abi = serde_json::from_str::<serde_json::Value>(&abi_str).unwrap();
    (wasm, abi)
}

// this only tests that contract can be built with ABI and responds to __contract_abi
// view call
#[tokio::test]
async fn test_embedded_abi() -> anyhow::Result<()> {
    let (wasm, _abi) = compile_project();
    let worker = test_utils::sandbox::start_sandbox().await?;
    let contract = worker.dev_deploy(&wasm).await?;

    let res = contract.view("__contract_abi").await?;

    let abi_root =
        serde_json::from_slice::<near_abi::AbiRoot>(&zstd::decode_all(&res.result[..])?)?;

    assert_eq!(abi_root.schema_version, "0.4.0");
    assert_eq!(abi_root.metadata.name, Some("mpc-contract".to_string()));

    Ok(())
}

#[test]
fn test_abi_has_not_changed() {
    let (_wasm, abi) = compile_project();
    insta::assert_json_snapshot!(abi,
        {
        ".metadata.wasm_hash" => "[WASM_HASH]",
        ".metadata.build.builder" => "[CARGO_NEAR_BUILD_VERSION]",
        ".metadata.build.compiler" => "[RUSTC_VERSION]"
    });
}

fn abi_additions(base: &serde_json::Value, extended: &serde_json::Value) -> serde_json::Value {
    let base_functions = base["body"]["functions"].as_array().unwrap();
    let functions: Vec<&serde_json::Value> = extended["body"]["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|function| {
            !base_functions
                .iter()
                .any(|known| known["name"] == function["name"])
        })
        .collect();
    let base_definitions = &base["body"]["root_schema"]["definitions"];
    let definitions: serde_json::Map<String, serde_json::Value> =
        extended["body"]["root_schema"]["definitions"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(name, _)| base_definitions.get(name.as_str()).is_none())
            .map(|(name, definition)| (name.clone(), definition.clone()))
            .collect();
    serde_json::json!({ "functions": functions, "definitions": definitions })
}

#[test]
#[expect(non_snake_case)]
fn read_rpc_abi__should_not_change() {
    // Given
    let (_wasm, abi) = compile_project();
    let (_wasm, abi_with_read_rpc) =
        compile_project_with_features("abi,read-rpc", "contract-read-rpc");

    // When
    let additions = abi_additions(&abi, &abi_with_read_rpc);

    // Then
    insta::assert_json_snapshot!(additions);
}
