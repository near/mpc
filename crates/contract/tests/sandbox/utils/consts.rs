use std::time::Duration;

use near_mpc_contract_interface::types::Protocol;

/* --- Protocol defaults --- */
pub const PARTICIPANT_LEN: usize = 10;
pub const ALL_PROTOCOLS: &[Protocol; 4] = &[
    Protocol::CaitSith,
    Protocol::Frost,
    Protocol::ConfidentialKeyDerivation,
    Protocol::RobustEcdsa,
];

/// Number of blocks until a pending yield times out in the sandbox.
pub const SIGNATURE_TIMEOUT_BLOCKS: u64 = 200;

pub const DEFAULT_MAX_TIMEOUT_TX_INCLUDED: Duration = Duration::from_secs(3);
