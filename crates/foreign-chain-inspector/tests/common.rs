use foreign_chain_inspector::{FanOut, RpcQuorum};
use near_mpc_bounded_collections::NonEmptyVec;
use near_mpc_contract_interface::types::ProviderId;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jsonrpsee::core::{
    client::BatchResponse,
    client::{ClientT, error::Error as RpcClientError},
    params::BatchRequestBuilder,
};
use serde::{Deserialize, Serialize};

/// A client that always returns a hard-coded response.
/// Useful for tests.
/// Note: We have to hold a closure and not just the response
/// because [`RpcClientError`] does not implement [`Clone`].
#[derive(Clone)]
pub struct FixedResponseRpcClient<RespFn> {
    response_fn: RespFn,
}

impl<RespFn> FixedResponseRpcClient<RespFn> {
    pub fn new(response_fn: RespFn) -> Self {
        Self { response_fn }
    }
}

pub fn mock_client_from_fixed_response(
    response: impl serde::Serialize + Clone,
) -> FixedResponseRpcClient<impl Fn() -> Result<serde_json::Value, RpcClientError>> {
    FixedResponseRpcClient {
        response_fn: move || Ok(serde_json::to_value(response.clone()).unwrap()),
    }
}

impl<RespFn> ClientT for FixedResponseRpcClient<RespFn>
where
    RespFn: Fn() -> Result<serde_json::Value, RpcClientError> + Sync,
{
    async fn request<R, Params>(&self, _method: &str, _params: Params) -> Result<R, RpcClientError>
    where
        R: serde::de::DeserializeOwned,
    {
        serde_json::from_value((self.response_fn)()?).map_err(RpcClientError::ParseError)
    }

    async fn notification<Params>(
        &self,
        _method: &str,
        _params: Params,
    ) -> Result<(), RpcClientError> {
        unimplemented!("notification() not used in tests")
    }

    async fn batch_request<'a, R>(
        &self,
        _batch: BatchRequestBuilder<'a>,
    ) -> Result<BatchResponse<'a, R>, RpcClientError>
    where
        R: serde::de::DeserializeOwned + std::fmt::Debug + 'a,
    {
        unimplemented!("batch_request() not used in tests")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse<T> {
    pub jsonrpc: String,
    pub result: T,
    pub id: u64,
}

/// Builds a mock RPC client that returns pre-configured responses in call order.
///
/// Each call to the resulting client pops the next response from the queue, regardless
/// of method name or params. Useful for tests of flows that issue a deterministic sequence
/// of RPC calls. Panics if the client is called more times than responses were configured;
/// excess responses are silently ignored.
#[derive(Default)]
pub struct SequentialResponseMockClientBuilder {
    responses: Vec<QueuedResponse>,
}

enum QueuedResponse {
    Value(serde_json::Value),
    Error(fn() -> RpcClientError),
}

/// Builds a mock RPC client that returns pre-configured responses.
///
/// Clones share the queue and its cursor.
impl SequentialResponseMockClientBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_response(mut self, response: impl serde::Serialize) -> Self {
        let value = serde_json::to_value(&response).unwrap();
        self.responses.push(QueuedResponse::Value(value));
        self
    }

    pub fn with_error(mut self, error: fn() -> RpcClientError) -> Self {
        self.responses.push(QueuedResponse::Error(error));
        self
    }

    pub fn build(
        self,
    ) -> FixedResponseRpcClient<
        impl Fn() -> Result<serde_json::Value, RpcClientError> + Clone + Send + Sync + 'static,
    > {
        let call_count = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(self.responses);
        FixedResponseRpcClient::new(move || {
            let count = call_count.fetch_add(1, Ordering::SeqCst);
            let response = responses.get(count).unwrap_or_else(|| {
                panic!(
                    "mock client received call #{} but only {} responses were configured",
                    count + 1,
                    responses.len(),
                )
            });
            match response {
                QueuedResponse::Value(value) => Ok(value.clone()),
                QueuedResponse::Error(make_error) => Err(make_error()),
            }
        })
    }
}

pub const INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);
pub const RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub fn http_client_for(server: &httpmock::MockServer) -> jsonrpsee::http_client::HttpClient {
    foreign_chain_rpc_factory::build_http_client(
        &mpc_node_config::ForeignChainProviderConfig {
            rpc_url: server.url("/"),
            auth: mpc_node_config::AuthConfig::None,
        },
        RPC_REQUEST_TIMEOUT,
    )
    .unwrap()
}

pub fn fan_out_of<Inspector>(inspectors: Vec<Inspector>) -> FanOut<Inspector> {
    let named: Vec<(ProviderId, Inspector)> = inspectors
        .into_iter()
        .enumerate()
        .map(|(index, inspector)| (provider_id(index), inspector))
        .collect();
    let inspectors: NonEmptyVec<(ProviderId, Inspector)> = named
        .try_into()
        .expect("test must provide at least one inspector");
    FanOut::new(inspectors)
}

pub fn provider_id(index: usize) -> ProviderId {
    ProviderId(format!("provider-{index}"))
}

/// Quorum 1 over every provider of `fan_out`, so any single verdict is accepted.
pub fn any_single_provider<Inspector, Recorder>(
    fan_out: &FanOut<Inspector, Recorder>,
) -> RpcQuorum {
    RpcQuorum {
        required: NonZeroUsize::MIN,
        whitelisted: fan_out.provider_ids().cloned().collect(),
    }
}

/// Property test strategies and helpers for simulated provider answers.
pub mod provider_answers {
    use std::future::Future;
    use std::iter;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use jsonrpsee::core::client::error::Error as RpcClientError;
    use proptest::arbitrary;
    use proptest::prelude::*;
    use serde_json::Value;

    use super::FixedResponseRpcClient;

    /// Parses each body in call order as a JSON RPC `result` value. Calls past the last body
    /// return an error.
    pub fn mock_client_from_raw_bodies(
        bodies: Vec<Vec<u8>>,
    ) -> FixedResponseRpcClient<
        impl Fn() -> Result<Value, RpcClientError> + Clone + Send + Sync + 'static,
    > {
        let call_count = Arc::new(AtomicUsize::new(0));
        let bodies = Arc::new(bodies);
        FixedResponseRpcClient::new(move || {
            let index = call_count.fetch_add(1, Ordering::SeqCst);
            let body = bodies
                .get(index)
                .ok_or_else(|| RpcClientError::Custom(format!("no answer for call #{index}")))?;
            serde_json::from_slice(body).map_err(RpcClientError::ParseError)
        })
    }

    pub fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// Includes small integers and hex strings among the leaves, so replaced fields often keep their
    /// expected type.
    pub fn any_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            arbitrary::any::<bool>().prop_map(Value::from),
            (0u64..300).prop_map(Value::from),
            arbitrary::any::<u64>().prop_map(Value::from),
            arbitrary::any::<i64>().prop_map(Value::from),
            arbitrary::any::<f64>().prop_map(Value::from),
            "0x[0-9a-fA-F]{0,70}".prop_map(Value::from),
            arbitrary::any::<String>().prop_map(Value::from),
        ];
        leaf.prop_recursive(4, 64, 8, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..8).prop_map(Value::from),
                prop::collection::btree_map(arbitrary::any::<String>(), inner, 0..8)
                    .prop_map(|fields| Value::Object(fields.into_iter().collect())),
            ]
        })
    }

    /// Mixes arbitrary bytes with JSON, because random bytes almost never parse as JSON.
    pub fn any_body() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            arbitrary::any::<Vec<u8>>(),
            any_json().prop_map(|value| serde_json::to_vec(&value).unwrap()),
        ]
    }

    /// `valid` lists the expected answers in call order, and each entry must be an object, an
    /// array or a string. Every truncated prefix is then invalid JSON, and a number or a boolean has
    /// the wrong type.
    pub fn with_one_malformed(valid: Vec<Value>) -> impl Strategy<Value = Vec<Vec<u8>>> {
        assert!(
            valid
                .iter()
                .all(|answer| answer.is_object() || answer.is_array() || answer.is_string())
        );
        (0..valid.len()).prop_flat_map(move |index| {
            let valid = valid.clone();
            let answer = serde_json::to_vec(&valid[index]).unwrap();
            let cut_short = (0..answer.len()).prop_map(move |length| answer[..length].to_vec());
            let wrong_type = prop_oneof![
                arbitrary::any::<bool>().prop_map(Value::from),
                arbitrary::any::<i64>().prop_map(Value::from),
            ]
            .prop_map(|value| serde_json::to_vec(&value).unwrap());
            prop_oneof![not_json(), cut_short, wrong_type]
                .prop_map(move |malformed| replace_answer(&valid, index, malformed))
        })
    }

    /// Replaces or removes one JSON node in `valid`. Pass the expected answers in call order.
    pub fn with_one_mutated(valid: Vec<Value>) -> impl Strategy<Value = Vec<Vec<u8>>> {
        (0..valid.len()).prop_flat_map(move |index| {
            let valid = valid.clone();
            let answer = valid[index].clone();
            let pointers = json_pointers(&answer);
            (prop::sample::select(pointers), prop::option::of(any_json())).prop_map(
                move |(pointer, replacement)| {
                    let mutated = mutate(answer.clone(), &pointer, replacement);
                    replace_answer(&valid, index, serde_json::to_vec(&mutated).unwrap())
                },
            )
        })
    }

    fn not_json() -> impl Strategy<Value = Vec<u8>> {
        arbitrary::any::<Vec<u8>>().prop_filter("must not parse as JSON", |bytes| {
            serde_json::from_slice::<Value>(bytes).is_err()
        })
    }

    fn replace_answer(valid: &[Value], index: usize, body: Vec<u8>) -> Vec<Vec<u8>> {
        valid
            .iter()
            .enumerate()
            .map(|(position, answer)| {
                if position == index {
                    body.clone()
                } else {
                    serde_json::to_vec(answer).unwrap()
                }
            })
            .collect()
    }

    fn json_pointers(value: &Value) -> Vec<String> {
        let children: Vec<(String, &Value)> = match value {
            Value::Object(fields) => fields
                .iter()
                .map(|(key, child)| (key.replace('~', "~0").replace('/', "~1"), child))
                .collect(),
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(position, child)| (position.to_string(), child))
                .collect(),
            _ => Vec::new(),
        };
        iter::once(String::new())
            .chain(children.into_iter().flat_map(|(token, child)| {
                json_pointers(child)
                    .into_iter()
                    .map(move |rest| format!("/{token}{rest}"))
            }))
            .collect()
    }

    fn mutate(mut answer: Value, pointer: &str, replacement: Option<Value>) -> Value {
        match (replacement, pointer.rsplit_once('/')) {
            (Some(replacement), _) => {
                if let Some(node) = answer.pointer_mut(pointer) {
                    *node = replacement;
                }
            }
            (None, None) => answer = Value::Null,
            (None, Some((parent, token))) => match answer.pointer_mut(parent) {
                Some(Value::Object(fields)) => {
                    fields.remove(&token.replace("~1", "/").replace("~0", "~"));
                }
                Some(Value::Array(items)) => {
                    items.remove(token.parse::<usize>().unwrap());
                }
                _ => {}
            },
        }
        answer
    }
}
