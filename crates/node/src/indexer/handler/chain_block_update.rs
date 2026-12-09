use super::ReadRpcRequestFromChain;
use crate::types::CKDId;
use crate::types::SignatureId;
use crate::types::VerifyForeignTxId;

use chain_gateway::event_subscriber::block_events::BlockContext;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types as dtos;
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct ChainBlockUpdate {
    pub block: BlockContext,
    pub signature_requests: Vec<SignatureRequestFromChain>,
    pub completed_signatures: Vec<SignatureId>,
    pub ckd_requests: Vec<CKDRequestFromChain>,
    pub completed_ckds: Vec<CKDId>,
    pub verify_foreign_tx_requests: Vec<VerifyForeignTxRequestFromChain>,
    pub completed_verify_foreign_txs: Vec<VerifyForeignTxId>,
    pub read_rpc_requests: Vec<ReadRpcRequestFromChain>,
    pub completed_read_rpcs: Vec<dtos::YieldId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct SignatureRequestFromChain {
    pub signature_id: SignatureId,
    pub receipt_id: CryptoHash,
    pub request: dtos::SignatureRequest,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct CKDRequestFromChain {
    pub ckd_id: CKDId,
    pub receipt_id: CryptoHash,
    pub request: dtos::CKDRequest,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct VerifyForeignTxRequestFromChain {
    pub verify_foreign_tx_id: VerifyForeignTxId,
    pub receipt_id: CryptoHash,
    pub request: dtos::VerifyForeignTransactionRequest,
}

#[cfg(test)]
mod test_utils {
    use super::{CKDRequestFromChain, SignatureRequestFromChain};
    use mpc_primitives::domain::DomainId;
    use near_account_id::AccountId;
    use near_indexer_primitives::CryptoHash;
    use near_mpc_contract_interface::types as dtos;
    use rand::Rng;

    impl SignatureRequestFromChain {
        pub fn with_random_ids(
            rng: &mut impl Rng,
            predecessor_id: AccountId,
            domain_id: DomainId,
            payload: dtos::Payload,
        ) -> Self {
            Self {
                signature_id: CryptoHash(rng.r#gen()).into(),
                receipt_id: CryptoHash(rng.r#gen()),
                request: dtos::SignatureRequest::new(
                    domain_id,
                    payload,
                    &predecessor_id,
                    "m/44'/60'/0'/0/0",
                ),
            }
        }
    }

    impl CKDRequestFromChain {
        pub fn with_random_ids(
            rng: &mut impl Rng,
            domain_id: DomainId,
            app_public_key: dtos::CKDAppPublicKey,
        ) -> Self {
            Self {
                ckd_id: CryptoHash(rng.r#gen()).into(),
                receipt_id: CryptoHash(rng.r#gen()),
                request: dtos::CKDRequest {
                    app_public_key,
                    domain_id,
                    app_id: [1u8; 32].into(),
                },
            }
        }
    }
}
