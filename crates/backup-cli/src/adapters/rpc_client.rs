use near_kit::rpc::ReqwestTransport;
use near_kit::{Near, reqwest};

/// A NEAR RPC client that opens a new connection for every request.
pub fn near_rpc_client(rpc_url: &str, chain_id: &str) -> Near {
    Near::custom(rpc_url, chain_id)
        .transport(ReqwestTransport::with_client(http_client()))
        .build()
}

/// We need a new connection per request because a kept-alive one stays on the backend a load
/// balancer first routed it to: when that backend fails, every poll fails with it until the
/// process restarts. Polls are at least a second apart, so the extra handshakes cost little.
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .expect("the default TLS backend should initialize")
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const JSON_RPC_RESULT: &str = r#"{"jsonrpc":"2.0","id":0,"result":{}}"#;

    /// Answers every request with a keep-alive JSON-RPC result, counting the connections accepted.
    async fn spawn_keep_alive_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{JSON_RPC_RESULT}",
            JSON_RPC_RESULT.len()
        );
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    while let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (url, connections)
    }

    #[tokio::test]
    async fn near_rpc_client__should_open_a_new_connection_per_request() {
        // Given
        let (url, connections) = spawn_keep_alive_server().await;
        let near = near_rpc_client(&url, "mainnet");

        // When
        for _ in 0..3 {
            near.rpc()
                .request::<_, serde_json::Value>("status", ())
                .await
                .unwrap();
        }

        // Then
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }
}
