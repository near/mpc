pub const fn current_mainnet() -> &'static [u8] {
    version_3_20_1()
}

pub const fn current_testnet() -> &'static [u8] {
    version_3_20_1()
}

pub const fn version_2_2_0() -> &'static [u8; 566653] {
    include_bytes!("../archive/signer-2_2_0.wasm")
}

pub const fn version_3_0_2() -> &'static [u8; 1165236] {
    include_bytes!("../archive/signer-3_0_2.wasm")
}

pub const fn version_3_2_0() -> &'static [u8; 1201393] {
    include_bytes!("../archive/signer-3_2_0.wasm")
}

pub const fn version_3_3_2() -> &'static [u8; 1223846] {
    include_bytes!("../archive/signer-3_3_2.wasm")
}

pub const fn version_3_4_1() -> &'static [u8; 1342917] {
    include_bytes!("../archive/signer-3_4_1.wasm")
}

pub const fn version_3_5_1() -> &'static [u8; 1396979] {
    include_bytes!("../archive/signer-3_5_1.wasm")
}

pub const fn version_3_6_0() -> &'static [u8; 1364062] {
    include_bytes!("../archive/signer-3_6_0.wasm")
}

pub const fn version_3_7_0() -> &'static [u8; 1402916] {
    include_bytes!("../archive/signer-3_7_0.wasm")
}

pub const fn version_3_8_1() -> &'static [u8; 1515608] {
    include_bytes!("../archive/signer-3_8_1.wasm")
}

pub const fn version_3_9_0() -> &'static [u8; 1481703] {
    include_bytes!("../archive/signer-3_9_0.wasm")
}

pub const fn version_3_9_1() -> &'static [u8; 1487766] {
    include_bytes!("../archive/signer-3_9_1.wasm")
}

pub const fn version_3_10_0() -> &'static [u8; 1495268] {
    include_bytes!("../archive/signer-3_10_0.wasm")
}

pub const fn version_3_10_1() -> &'static [u8; 1495835] {
    include_bytes!("../archive/signer-3_10_1.wasm")
}

pub const fn version_3_11_2() -> &'static [u8; 1439260] {
    include_bytes!("../archive/signer-3_11_2.wasm")
}

pub const fn version_3_12_0() -> &'static [u8; 1482860] {
    include_bytes!("../archive/signer-3_12_0.wasm")
}

pub const fn version_3_13_0() -> &'static [u8; 1509901] {
    include_bytes!("../archive/signer-3_13_0.wasm")
}

pub const fn version_3_14_0() -> &'static [u8; 1187525] {
    include_bytes!("../archive/signer-3_14_0.wasm")
}

pub const fn version_3_14_1() -> &'static [u8; 1182130] {
    include_bytes!("../archive/signer-3_14_1.wasm")
}

pub const fn version_3_15_0() -> &'static [u8; 1229682] {
    include_bytes!("../archive/signer-3_15_0.wasm")
}

pub const fn version_3_15_1() -> &'static [u8; 1222852] {
    include_bytes!("../archive/signer-3_15_1.wasm")
}

pub const fn version_3_16_0() -> &'static [u8; 1210227] {
    include_bytes!("../archive/signer-3_16_0.wasm")
}

pub const fn version_3_17_0() -> &'static [u8; 1163767] {
    include_bytes!("../archive/signer-3_17_0.wasm")
}

pub const fn version_3_18_0() -> &'static [u8; 1127811] {
    include_bytes!("../archive/signer-3_18_0.wasm")
}

pub const fn version_3_19_0() -> &'static [u8; 1095729] {
    include_bytes!("../archive/signer-3_19_0.wasm")
}

pub const fn version_3_20_1() -> &'static [u8; 1085743] {
    include_bytes!("../archive/signer-3_20_1.wasm")
}

#[cfg(test)]
#[cfg(feature = "external-services-tests")]
mod tests {
    use super::*;

    use sha2::Digest;

    #[tokio::test]
    async fn mainnet_contract_should_be_up_to_date() {
        let on_chain_right_now =
            fetch_contract_code_hash("https://rpc.mainnet.near.org", "v1.signer").await;

        assert_eq!(hash(current_mainnet()), on_chain_right_now);
    }

    #[tokio::test]
    async fn testnet_contract_should_be_up_to_date() {
        let on_chain_right_now =
            fetch_contract_code_hash("https://rpc.testnet.near.org", "v1.signer-prod.testnet")
                .await;

        assert_eq!(hash(current_testnet()), on_chain_right_now);
    }

    async fn fetch_contract_code_hash(rpc_endpoint: &str, account_id: &str) -> [u8; 32] {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "dontcare",
            "method": "query",
            "params": {
                "request_type": "view_account",
                "finality": "final",
                "account_id": account_id
            }
        });

        let response = reqwest::Client::new()
            .post(rpc_endpoint)
            .timeout(std::time::Duration::from_secs(10))
            .json(&body)
            .send()
            .await
            .expect("contract request should succeed")
            .json::<RpcResponse>()
            .await
            .expect("contract response should be valid JSON");

        bs58::decode(&response.result.code_hash)
            .into_vec()
            .expect("response should be base58 encoded")
            .try_into()
            .expect("should be 32 bytes")
    }

    fn hash(code: &[u8]) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        hasher.update(code);
        hasher.finalize().into()
    }

    #[derive(serde::Deserialize)]
    struct RpcResponse {
        result: RpcResult,
    }

    #[derive(serde::Deserialize)]
    struct RpcResult {
        code_hash: String,
    }
}
