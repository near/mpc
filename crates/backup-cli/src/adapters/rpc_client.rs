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
/// process restarts. Polls are at least seconds apart, so the extra handshakes cost nothing.
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .build()
        .expect("reqwest builds a client from a configuration without TLS or proxy options")
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Answers every request with an empty keep-alive response, counting the connections accepted.
    async fn spawn_keep_alive_server() -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    while let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                        if stream.write_all(response).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (url, connections)
    }

    #[tokio::test]
    async fn http_client__should_open_a_new_connection_per_request() {
        // Given
        let (url, connections) = spawn_keep_alive_server().await;
        let client = http_client();

        // When
        for _ in 0..3 {
            client.get(&url).send().await.unwrap();
        }

        // Then
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }
}
