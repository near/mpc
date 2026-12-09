use near_mpc_contract_interface::types::{
    Ed25519PublicKey, Ed25519Signature, EvmExtractedValue, EvmExtractor, EvmFinality,
    EvmRpcRequest, EvmTxId, ExtractedValue, ForeignChainRpcRequest, Hash256, K256Signature,
    PublicKey, Secp256k1PublicKey, SignatureResponse,
};

const DOMAIN_KEY_SEED: u8 = 7;
const OTHER_KEY_SEED: u8 = 8;

pub(crate) fn domain_public_key() -> PublicKey {
    public_key(DOMAIN_KEY_SEED)
}

pub(crate) fn other_public_key() -> PublicKey {
    public_key(OTHER_KEY_SEED)
}

pub(crate) fn sign(payload_hash: &Hash256) -> SignatureResponse {
    let (signature, recovery_id) = signing_key(DOMAIN_KEY_SEED)
        .sign_prehash_recoverable(payload_hash.as_slice())
        .unwrap();
    SignatureResponse::Secp256k1(K256Signature::from_ecdsa_recoverable(
        &signature,
        recovery_id,
    ))
}

pub(crate) fn ed25519_public_key() -> PublicKey {
    PublicKey::Ed25519(Ed25519PublicKey([DOMAIN_KEY_SEED; 32]))
}

pub(crate) fn ed25519_signature() -> SignatureResponse {
    SignatureResponse::Ed25519 {
        signature: Ed25519Signature::from([DOMAIN_KEY_SEED; 64]),
    }
}

fn public_key(seed: u8) -> PublicKey {
    PublicKey::Secp256k1(Secp256k1PublicKey::from(&k256::PublicKey::from(
        signing_key(seed).verifying_key(),
    )))
}

fn signing_key(seed: u8) -> k256::ecdsa::SigningKey {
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
