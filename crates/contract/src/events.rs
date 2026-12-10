use near_mpc_contract_interface::events::ReadRpcYieldCreated;
use near_sdk::near;

/// The macro takes the event name from the variant name. The standard and the versions must
/// match the constants in [`near_mpc_contract_interface::events`].
#[near(event_json(standard = "mpc"))]
#[derive(Debug)]
pub(crate) enum MpcContractEvent {
    #[event_version("1.0.0")]
    ReadRpcYieldCreated(ReadRpcYieldCreated),
}
