#![doc = include_str!("../README.md")]
#[cfg(feature = "call-args")]
pub mod call_args;

pub mod deposits;

#[cfg(feature = "client")]
pub mod client;

pub mod method_names;
pub mod types {
    pub use attestation::{
        Attestation, Collateral, DstackAttestation, EventLog, HexVec, MockAttestation,
        StoredAttestation, TcbInfo, VerifiedAttestation, VerifiedDstackAttestation,
        VerifiedMeasurements,
    };
    pub use config::{Config, DEFAULT_KEY_REFRESH_PERIOD_SECONDS, InitConfig};
    pub use foreign_chain::*;
    pub use participants::{
        MAX_PARTICIPANT_URL_BYTES, ParticipantId, ParticipantInfo, ParticipantUrl, Participants,
    };

    pub use ckd::{CKDAppPublicKey, CKDAppPublicKeyPV, CKDRequestArgs, CkdAppId};
    pub use near_mpc_crypto_types::CKDResponse;
    pub use near_mpc_crypto_types::ckd::CKDRequest;

    pub use near_mpc_crypto_types::kdf;
    pub use node_migrations::{BackupServiceInfo, DestinationNodeInfo, MigrationInfo};
    pub use primitives::{AccountId, DomainId, Tweak};
    pub use sign::*;
    pub use state::{
        AddDomainsVotes, AttemptId, AuthenticatedAccountId, AuthenticatedParticipantId, BlockCount,
        BlockHeight, Curve, DomainConfig, DomainPurpose, DomainRegistry, EpochId,
        GovernanceThreshold, GovernanceThresholdParameters, GovernanceThresholdParametersVotes,
        InitializingContractState, KeyEvent, KeyEventId, KeyEventInstance, KeyForDomain, Keyset,
        ParticipantCount, ProposedGovernanceThresholdParameters, Protocol, ProtocolContractState,
        ReconstructionThreshold, ResharingContractState, RunningContractState, SigningThreshold,
        protocol_state_to_string,
    };
    pub use tee::{
        AllowedMpcDockerImageHash, CodeHashesVotes, ExpectedMeasurements, LauncherHashVotes,
        LauncherVoteAction, MeasurementVoteAction, MeasurementVotes, NodeInfo,
    };

    pub use updates::{Update, UpdateHash};

    // Re-export hash types used in DTO fields
    pub use mpc_primitives::hash::{
        GenesisHash, KeyProviderEventDigest, LauncherDockerComposeHash, LauncherImageHash,
        MrtdHash, NodeImageHash, ProposalHash, Rtmr0Hash, Rtmr1Hash, Rtmr2Hash,
        TeeVerifierCodeHash,
    };

    // Re-export crypto types from near-mpc-crypto-types
    pub use near_mpc_crypto_types::{
        Bls12381G1PublicKey, Bls12381G2PublicKey, CryptoConversionError, Ed25519PublicKey,
        Ed25519Signature, K256AffinePoint, K256Scalar, K256Signature, ParsePublicKeyError,
        PublicKey, PublicKeyExtended, Secp256k1PublicKey, SignatureResponse,
    };

    mod attestation;
    mod ckd;
    mod config;
    mod foreign_chain;
    mod node_migrations;
    mod participants;
    mod primitives;
    mod sign;
    mod state;
    mod tee;
    mod updates;
}

#[cfg(feature = "blstrs")]
pub use near_mpc_crypto_types::blstrs;

#[cfg(feature = "near")]
pub use near_mpc_crypto_types::near_sdk;

#[cfg(feature = "k256")]
pub use near_mpc_crypto_types::k256;

#[cfg(feature = "curve25519-dalek")]
pub use near_mpc_crypto_types::curve25519_dalek;
#[cfg(feature = "ed25519-dalek")]
pub use near_mpc_crypto_types::ed25519_dalek;
