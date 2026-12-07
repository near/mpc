use ed25519_dalek::Signer;
use near_mpc_contract_interface::types::{
    Ed25519PublicKey, Ed25519Signature, EvmExtractedValue, EvmExtractor, EvmFinality,
    EvmRpcRequest, EvmTxId, ExtractedValue, ForeignChainRpcRequest, Hash256, K256Signature,
    PublicKey, Secp256k1PublicKey, SignatureResponse,
};

#[derive(Clone, Copy)]
pub(crate) enum Scheme {
    Ed25519,
    Secp256k1,
}

const DOMAIN_KEY_SEED: u8 = 7;
const OTHER_KEY_SEED: u8 = 8;

pub(crate) fn domain_public_key(scheme: Scheme) -> PublicKey {
    public_key(scheme, DOMAIN_KEY_SEED)
}

pub(crate) fn other_public_key(scheme: Scheme) -> PublicKey {
    public_key(scheme, OTHER_KEY_SEED)
}

pub(crate) fn sign(scheme: Scheme, payload_hash: &Hash256) -> SignatureResponse {
    match scheme {
        Scheme::Ed25519 => SignatureResponse::Ed25519 {
            signature: Ed25519Signature::from(
                ed25519_signing_key(DOMAIN_KEY_SEED).sign(payload_hash.as_slice()),
            ),
        },
        Scheme::Secp256k1 => {
            let (signature, recovery_id) = secp256k1_signing_key(DOMAIN_KEY_SEED)
                .sign_prehash_recoverable(payload_hash.as_slice())
                .unwrap();
            SignatureResponse::Secp256k1(K256Signature::from_ecdsa_recoverable(
                &signature,
                recovery_id,
            ))
        }
    }
}

fn public_key(scheme: Scheme, seed: u8) -> PublicKey {
    match scheme {
        Scheme::Ed25519 => PublicKey::Ed25519(Ed25519PublicKey::from(
            &ed25519_signing_key(seed).verifying_key(),
        )),
        Scheme::Secp256k1 => PublicKey::Secp256k1(Secp256k1PublicKey::from(
            &k256::PublicKey::from(secp256k1_signing_key(seed).verifying_key()),
        )),
    }
}

fn ed25519_signing_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn secp256k1_signing_key(seed: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap()
}

pub(crate) fn ethereum_request(tx_id: EvmTxId) -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
        tx_id,
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub(crate) fn block_hash_values(block_hash: Hash256) -> Vec<ExtractedValue> {
    vec![ExtractedValue::EvmExtractedValue(
        EvmExtractedValue::BlockHash(block_hash),
    )]
}
