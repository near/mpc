//! NEAR contract transport: the payload and vocabulary types of contract
//! calls and views, the [`CallContract`]/[`ViewContract`] traits implemented
//! once per transport backend, the overridable [`FunctionCall`], and the
//! deserializing [`ViewCall`] and subscription machinery on top. Everything but the payload types lives
//! behind the opt-in `traits` feature; the `near-kit` feature adds
//! [`CallContract`]/[`ViewContract`] backends over near-kit's client.

#[cfg(feature = "traits")]
mod function_call;
#[cfg(all(feature = "traits", any(test, feature = "test-utils")))]
pub mod mock;
#[cfg(feature = "near-kit")]
mod near_kit_backend;
#[cfg(feature = "traits")]
mod traits;
mod types;
#[cfg(feature = "traits")]
mod views;

#[cfg(feature = "traits")]
pub use function_call::FunctionCall;
#[cfg(feature = "traits")]
pub use traits::CallContract;
#[cfg(feature = "traits")]
pub use views::{
    Borsh, DeserializationError, DeserializeAs, Deserializer, HasPollInterval, Json, ObservedState,
    PollInterval, SerializedObservation, Subscription, TransportError, ViewArgs, ViewCall,
    ViewContract, WaitError, WatchContractState,
};

pub use near_block_primitives::{BlockCount, BlockHeight};
#[cfg(feature = "near-kit")]
pub use near_kit_backend::{NearKitCallError, NearKitCaller, NearKitViewError};
pub use types::{FunctionCallArgs, NearGas, NearToken};
