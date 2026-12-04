use crate::crypto_shared::kdf::TweakNotOnCurve;
use crate::primitives::domain::MIN_RECONSTRUCTION_THRESHOLD;
use crate::primitives::key_state::{EpochId, Keyset};
use crate::tee::tee_state::AttestationSubmissionError;
use near_account_id::AccountId;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::{
    DomainId, DomainPurpose, ForeignChain, ParticipantCount, Protocol,
};
use near_sdk::FunctionError;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeMigrationError {
    #[error("Node does not have an ongoing recovery")]
    MigrationNotFound,
    #[error(
        "The transaction was submitted by a different public key than expected. Found: {found:?}, expected: {expected:?}"
    )]
    AccountPublicKeyMismatch {
        found: near_sdk::PublicKey,
        expected: near_sdk::PublicKey,
    },
    #[error(
        "The submitted keyset differs from the expected keyset. Found: {found:?}, expected: {expected:?}"
    )]
    KeysetMismatch { found: Keyset, expected: Keyset },
    #[error("TLS public key {tls_public_key:?} is already claimed by account {account_id}.")]
    TlsKeyAlreadyClaimed {
        tls_public_key: dtos::Ed25519PublicKey,
        account_id: AccountId,
    },
    #[error(
        "The destination node carries the caller's current TLS public key. A migration must move the participant to a node with a different TLS key; use `update_participant_url` to change only the url."
    )]
    DestinationTlsKeyUnchanged,
    #[error(
        "The caller has no node stored under the destination TLS public key; the new node must submit its attestation first."
    )]
    DestinationNodeNotFound,
    #[error(
        "The destination signer key differs from the one its node attested with. Found: {found:?}, expected: {expected:?}"
    )]
    DestinationSignerKeyMismatch {
        found: dtos::Ed25519PublicKey,
        expected: dtos::Ed25519PublicKey,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TeeError {
    #[error(
        "Due to previously failed TEE validation, the network is not accepting new requests at this point in time. Try again later."
    )]
    TeeValidationFailed,
    #[error("The TEE verifier rejected the quote: {reason}")]
    QuoteRejected { reason: String },
    #[error("The TEE verifier did not answer the verify_quote_with_collateral_dates call.")]
    VerifierUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("Request has timed out.")]
    Timeout,
    #[error(
        "Pending-request queue is full for this request key (limit: {limit}). Try again once an in-flight response or timeout has cleared room."
    )]
    PendingRequestQueueFull { limit: u8 },
    #[cfg(feature = "read-rpc")]
    #[error("The new yield id is already pending.")]
    YieldIdAlreadyPending,
    #[cfg(feature = "read-rpc")]
    #[error("The read_rpc yield counter overflowed.")]
    YieldCounterOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RespondError {
    #[error("The provided signature is invalid.")]
    InvalidSignature,
    #[error(
        "The provided signature scheme does not match. MPC response: {mpc_scheme:?}, user request: {user_scheme:?}"
    )]
    SignatureSchemeMismatch {
        mpc_scheme: Box<dtos::SignatureResponse>,
        user_scheme: Box<crate::crypto_shared::types::PublicKeyExtended>,
    },
    #[error("The provided domain was not found.")]
    DomainNotFound,
    #[error("The provided tweak is not on the curve of the public key.")]
    TweakNotOnCurve,
    #[error("The response payload hash does not match the hash expected by the request.")]
    UnexpectedPayloadHash,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum PublicKeyError {
    #[error("The provided domain was not found.")]
    DomainNotFound,
    #[error("The provided tweak is not on the curve of the public key.")]
    TweakNotOnCurve,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum KeyEventError {
    #[error("Key event Id mismatch")]
    KeyEventIdMismatch,
    #[error(
        "Can not start a new reshare or keygen instance while the current instance is still active."
    )]
    ActiveKeyEvent,
    #[error("Expected ongoing reshare")]
    NoActiveKeyEvent,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum VoteError {
    #[error("Voting account is not the leader of the current reshare or keygen instance.")]
    VoterNotLeader,
    #[error("Vote already casted.")]
    VoteAlreadySubmitted,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum InvalidParameters {
    #[error("Malformed payload: {reason}")]
    MalformedPayload { reason: String },
    #[error("Attached deposit is lower than required. Attached: {attached}, required: {required}")]
    InsufficientDeposit { attached: u128, required: u128 },
    #[error(
        "attached deposit {attached} must be exactly the attestation storage fee times the requested grants, {required}"
    )]
    UnexpectedDeposit { attached: u128, required: u128 },
    #[error(
        "no attestation storage grant available for {account_id}; prepay one with prepay_attestation_storage"
    )]
    NoAttestationStorageGrant { account_id: String },
    #[error("Provided gas is lower than required. Provided: {provided}, required: {required}")]
    InsufficientGas { provided: u64, required: u64 },
    #[error("This sign request has timed out, was completed, or never existed.")]
    RequestNotFound,
    #[error(
        "The submitted update is not backed by a governance threshold of current participants."
    )]
    UpdateNotApproved,
    #[error("Participant already in set.")]
    ParticipantAlreadyInSet,
    #[error("Participant id already used.")]
    ParticipantAlreadyUsed,
    #[error("The provided domain ID, {provided}, was not found.")]
    DomainNotFound { provided: DomainId },
    #[error("Provided Epoch Id, {provided}, does not match expected, {expected}.")]
    EpochMismatch {
        provided: EpochId,
        expected: EpochId,
    },
    #[error("Next domain ID mismatch")]
    NextDomainIdMismatch,
    #[error("Invalid domain ID.")]
    InvalidDomainId,
    #[error("Domain {domain_id} has purpose {actual:?}, but this method requires {expected:?}.")]
    WrongDomainPurpose {
        domain_id: DomainId,
        expected: DomainPurpose,
        actual: DomainPurpose,
    },
    #[error("Invalid TEE Remote Attestation: {reason}")]
    InvalidTeeRemoteAttestation { reason: String },
    #[error("Caller is not the signer account.")]
    CallerNotSigner,
    #[error("Requested foreign chain, {requested:?}, is not available.")]
    ForeignChainNotAvailable { requested: ForeignChain },
    #[cfg(feature = "read-rpc")]
    #[error("The provided public key is not the root public key of any domain.")]
    UnknownDomainPublicKey,
    #[cfg(feature = "read-rpc")]
    #[error("Invalid read_rpc request: {0}")]
    InvalidReadRpcRequest(near_mpc_sdk::foreign_chain::validation::ReadRpcRequestValidationError),
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum InvalidState {
    #[error("The protocol is not Running.")]
    ProtocolStateNotRunning,
    #[error("Protocol state is not resharing.")]
    ProtocolStateNotResharing,
    #[error("Protocol state is not initializing.")]
    ProtocolStateNotInitializing,
    #[error("Protocol state is not running, nor resharing.")]
    ProtocolStateNotRunningNorResharing,
    #[error("Unexpected protocol state: {state_name}")]
    UnexpectedProtocolState { state_name: &'static str },
    #[error("Cannot load in contract due to missing state")]
    ContractStateIsMissing,
    #[error("Participant index out of range")]
    ParticipantIndexOutOfRange,
    #[error("Not a participant: {account_id}")]
    NotParticipant { account_id: AccountId },
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum InvalidThreshold {
    #[error("GovernanceThreshold does not meet the minimum absolute requirement")]
    MinAbsRequirementFailed,
    #[error(
        "GovernanceThreshold is below the minimum required relative to the participant count: require at least {required}, found {found}"
    )]
    MinRelRequirementFailed { required: u64, found: u64 },
    #[error("GovernanceThreshold must not exceed number of participants: max {max}, found {found}")]
    MaxRequirementFailed { max: ParticipantCount, found: u64 },
    #[error(
        "GovernanceThreshold exceeds the maximum allowed relative to the participant count: max {max}, found {found}"
    )]
    MaxRelRequirementFailed { max: u64, found: u64 },
    #[error(
        "GovernanceThreshold {governance_threshold} is below the largest ReconstructionThreshold {reconstruction_threshold}"
    )]
    BelowReconstructionThreshold {
        reconstruction_threshold: u64,
        governance_threshold: u64,
    },
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum InvalidCandidateSet {
    #[error("Set of proposed participants must contain at least `threshold` old participants.")]
    InsufficientOldParticipants,
    #[error("Existing participant {account_id} changed ID from {old_id} to {new_id}.")]
    ParticipantIdChanged {
        account_id: AccountId,
        old_id: u32,
        new_id: u32,
    },
    #[error("Existing participant {account_id} changed info (url or tls_public_key).")]
    ParticipantInfoChanged { account_id: AccountId },
    #[error(
        "New participant {account_id} reuses ID {new_id} already assigned to existing participant {existing_account_id}."
    )]
    NewParticipantReusesOldId {
        account_id: AccountId,
        new_id: u32,
        existing_account_id: AccountId,
    },
    #[error("Participant ID {id} is not less than next_id {next_id}.")]
    ParticipantIdNotLessThanNextId { id: u32, next_id: u32 },
    #[error("Duplicate participant IDs found.")]
    DuplicateParticipantIds,
    #[error("Duplicate account IDs found.")]
    DuplicateAccountIds,
    #[error("Duplicate TLS public keys found.")]
    DuplicateTlsPublicKeys,
    #[error("New Participant ids need to be unique and contiguous.")]
    NewParticipantIdsNotContiguous,
    #[error("New Participant ids need to not skip any unused participant ids.")]
    NewParticipantIdsTooHigh,
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum ConversionError {
    #[error("Data conversion error: {reason}")]
    DataConversion { reason: String },
}

#[derive(Debug, PartialEq, Eq, Clone, thiserror::Error)]
pub enum DomainError {
    #[error("No such domain.")]
    NoSuchDomain,
    #[error("Newly proposed domain IDs are not contiguous. Expected id: {expected_id}")]
    NewDomainIdsNotContiguous { expected_id: DomainId },
    #[error("vote_add_domains must add at least one domain")]
    AddDomainsMustAddAtLeastOneDomain,
    #[error("Invalid list of domains provided")]
    InvalidDomains,
    #[error("Domains from keyset do not match the provided domains")]
    DomainsMismatch,
    #[error(
        "Invalid protocol-purpose combination: protocol {protocol:?} is not compatible with purpose {purpose:?}"
    )]
    InvalidProtocolPurposeCombination {
        protocol: Protocol,
        purpose: DomainPurpose,
    },
    #[error(
        "Reconstruction threshold must be at least {}.",
        MIN_RECONSTRUCTION_THRESHOLD
    )]
    ReconstructionThresholdTooLow,
    #[error(
        "Reconstruction threshold {reconstruction_threshold} exceeds participant count {participants}."
    )]
    ReconstructionThresholdExceedsParticipants {
        reconstruction_threshold: u64,
        participants: ParticipantCount,
    },
    #[error(
        "Protocol {protocol:?} requires at least {required} participants, found {participants}."
    )]
    InsufficientParticipantsForProtocol {
        protocol: Protocol,
        required: u64,
        participants: ParticipantCount,
    },
    #[error(
        "Resharing proposal references domain ID {domain_id}, which is not in the current registry."
    )]
    UnknownDomainInProposal { domain_id: DomainId },
}

/// A list specifying general categories of MPC Contract errors.
#[derive(Clone, Debug, Eq, PartialEq, FunctionError, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An error occurred while node is performing respond call.
    #[error(transparent)]
    Respond(#[from] RespondError),
    /// An error occurred while user is performing public_key_* call.
    #[error(transparent)]
    PublicKey(#[from] PublicKeyError),
    /// An error occurred while node is performing vote_* call.
    #[error(transparent)]
    Vote(#[from] VoteError),
    // Invalid parameters errors
    #[error(transparent)]
    InvalidParameters(#[from] InvalidParameters),
    // Invalid state errors
    #[error(transparent)]
    InvalidState(#[from] InvalidState),
    // Conversion errors
    #[error(transparent)]
    ConversionError(#[from] ConversionError),
    // Invalid state errors
    #[error(transparent)]
    InvalidThreshold(#[from] InvalidThreshold),
    // Invalid Candidate errors
    #[error(transparent)]
    InvalidCandidateSet(#[from] InvalidCandidateSet),
    // Key event errors
    #[error(transparent)]
    KeyEventError(#[from] KeyEventError),
    // Domain errors
    #[error(transparent)]
    DomainError(#[from] DomainError),
    // Tee errors
    #[error(transparent)]
    TeeError(#[from] TeeError),
    // Tee errors
    #[error(transparent)]
    NodeMigrationError(#[from] NodeMigrationError),
    // Tee attestation submission errors
    #[error(transparent)]
    AttestationSubmission(#[from] AttestationSubmissionError),
}

impl From<TweakNotOnCurve> for PublicKeyError {
    fn from(_: TweakNotOnCurve) -> Self {
        Self::TweakNotOnCurve
    }
}

impl From<TweakNotOnCurve> for RespondError {
    fn from(_: TweakNotOnCurve) -> Self {
        Self::TweakNotOnCurve
    }
}
