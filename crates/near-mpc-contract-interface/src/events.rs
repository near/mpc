//! [NEP 297](https://github.com/near/NEPs/blob/master/neps/nep-0297.md) events the MPC contract
//! logs.

use serde::{Deserialize, Serialize};

use crate::types::{DomainId, YieldId};

pub const MPC_CONTRACT_EVENT_STANDARD: &str = "mpc";

pub const EVENT_JSON_PREFIX: &str = "EVENT_JSON:";

/// Event `data` that [`read_rpc`](crate::method_names::READ_RPC) logs to announce its [`YieldId`].
/// Take the line only from a successful `read_rpc` receipt of the MPC contract. A failed receipt
/// keeps its logs, and any contract can log the same line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRpcYieldCreated {
    pub yield_id: YieldId,
    /// The foreign transaction domain that the request's root public key resolves to.
    pub domain_id: DomainId,
}

impl ReadRpcYieldCreated {
    pub const EVENT: &str = "read_rpc_yield_created";
    pub const VERSION: &str = "1.0.0";

    /// Returns `None` if `line` is not a valid [`Self`] event at [`Self::VERSION`].
    pub fn from_log_line(line: &str) -> Option<Self> {
        let event: Nep297Event<Self> =
            serde_json::from_str(line.strip_prefix(EVENT_JSON_PREFIX)?).ok()?;
        let is_this_event = event.standard == MPC_CONTRACT_EVENT_STANDARD
            && event.event == Self::EVENT
            && event.version == Self::VERSION;
        is_this_event.then_some(event.data)
    }
}

#[derive(Deserialize)]
struct Nep297Event<T> {
    standard: String,
    version: String,
    event: String,
    data: T,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use rstest::rstest;
    use serde_json::json;

    fn read_rpc_yield_created() -> ReadRpcYieldCreated {
        ReadRpcYieldCreated {
            yield_id: YieldId([0xab; 32]),
            domain_id: DomainId(3),
        }
    }

    fn log_line(standard: &str, version: &str, event: &str, data: serde_json::Value) -> String {
        let event = json!({
            "standard": standard,
            "version": version,
            "event": event,
            "data": data,
        });
        format!("{EVENT_JSON_PREFIX}{event}")
    }

    fn read_rpc_log_line(standard: &str, version: &str, event: &str) -> String {
        log_line(
            standard,
            version,
            event,
            serde_json::to_value(read_rpc_yield_created()).unwrap(),
        )
    }

    #[test]
    fn read_rpc_yield_created__should_round_trip_through_a_log_line() {
        // Given
        let event = read_rpc_yield_created();

        // When
        let line = read_rpc_log_line(
            MPC_CONTRACT_EVENT_STANDARD,
            ReadRpcYieldCreated::VERSION,
            ReadRpcYieldCreated::EVENT,
        );
        let parsed = ReadRpcYieldCreated::from_log_line(&line);

        // Then
        insta::assert_snapshot!(line);
        assert_eq!(parsed, Some(event));
    }

    #[test]
    fn read_rpc_yield_created__should_accept_unknown_fields() {
        // Given
        let event = json!({
            "standard": MPC_CONTRACT_EVENT_STANDARD,
            "version": ReadRpcYieldCreated::VERSION,
            "event": ReadRpcYieldCreated::EVENT,
            "data": {"yield_id": "ab".repeat(32), "domain_id": 3, "extra": 1},
            "extra": "field",
        });
        let line = format!("{EVENT_JSON_PREFIX}{event}");

        // When
        let parsed = ReadRpcYieldCreated::from_log_line(&line);

        // Then
        assert_eq!(parsed, Some(read_rpc_yield_created()));
    }

    #[rstest]
    #[case::other_standard(read_rpc_log_line("nep171", "1.0.0", "read_rpc_yield_created"))]
    #[case::other_version(read_rpc_log_line("mpc", "2.0.0", "read_rpc_yield_created"))]
    #[case::other_event(read_rpc_log_line("mpc", "1.0.0", "some_other_event"))]
    #[case::no_prefix(
        read_rpc_log_line("mpc", "1.0.0", "read_rpc_yield_created")
            .replacen(EVENT_JSON_PREFIX, "", 1)
    )]
    #[case::bad_json("EVENT_JSON:{".to_string())]
    #[case::short_yield_id(log_line(
        "mpc",
        "1.0.0",
        "read_rpc_yield_created",
        json!({"yield_id": "abcd", "domain_id": 3})
    ))]
    #[case::no_domain_id(log_line(
        "mpc",
        "1.0.0",
        "read_rpc_yield_created",
        json!({"yield_id": "ab".repeat(32)})
    ))]
    #[case::plain_log("read_rpc: predecessor=alice.near".to_string())]
    fn read_rpc_yield_created__should_reject_invalid_lines(#[case] line: String) {
        // When
        let event = ReadRpcYieldCreated::from_log_line(&line);

        // Then
        assert_eq!(event, None);
    }
}
