//! Data types stored by Blaire.

use serde::{Deserialize, Serialize};

pub use near_account_id::AccountId;
pub use near_block_primitives::BlockHeight;
pub use near_mpc_crypto_types::Ed25519PublicKey as TlsKey;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistedAccount {
    pub account_id: AccountId,
    pub added_by: UserId,
    pub added_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcNode {
    pub account_id: AccountId,
    pub tls_key: TlsKey,
    pub added_at: Timestamp,
    pub block_height: BlockHeight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedData {
    pub account_id: AccountId,
    pub tls_key: TlsKey,
    pub node_report: StoredNodeReport,
    pub received_at: Timestamp,
}

/// The report a node sent, kept as opaque JSON so stored records do not
/// depend on the wire format in `blaire_interface`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StoredNodeReport(pub serde_json::Value);

impl TryFrom<blaire_interface::NodeReport> for StoredNodeReport {
    type Error = serde_json::Error;

    fn try_from(report: blaire_interface::NodeReport) -> Result<Self, Self::Error> {
        serde_json::to_value(report).map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserId(pub u64);

/// Point in time, in seconds since the Unix epoch (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub u64);
