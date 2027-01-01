#![no_std]

extern crate alloc;

pub mod attestation;
#[cfg(feature = "local-verify")]
pub mod connection_evidence;
pub mod report_data;

#[cfg(feature = "local-verify")]
pub use ::attestation::dcap_conversions;
pub use ::attestation::{EventLog, HexBytes, TcbInfo, collateral, quote};
