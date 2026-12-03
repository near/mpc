// Provider responses are untrusted, and the release build aborts on a panic.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::get_unwrap,
    clippy::as_conversions
)]
// clippy.toml has no test option for these two lints.
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects, clippy::string_slice))]

pub mod aptos;
pub mod bitcoin;
pub mod evm;
pub mod starknet;
pub mod sui;
pub mod svm;

// Helper macro to implement ToRpcParams for types that implement serde::Serialize.
macro_rules! to_rpc_params_impl {
    () => {
        fn to_rpc_params(
            self,
        ) -> Result<Option<Box<serde_json::value::RawValue>>, serde_json::Error> {
            let json = serde_json::value::to_raw_value(&self)?;
            Ok(Some(json))
        }
    };
}

pub(crate) use to_rpc_params_impl;
