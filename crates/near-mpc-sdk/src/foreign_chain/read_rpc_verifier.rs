use near_mpc_contract_interface::types::{
    self, BlockHeight, ForeignTxSignPayload, ForeignTxSignPayloadV2, ReadRpcOutcome,
    ReadRpcRequestArgs, ReadRpcResponse, YieldId,
};

use super::VerifyForeignChainError;

/// Checks that the network signed `response` as an answer to `request_args` under
/// [`ReadRpcRequestArgs::domain_public_key`].
///
/// Pass `request_args` from your own records. The verifier takes the yield id, block height and
/// outcome from `response`. It accepts every [`ReadRpcOutcome`].
///
/// A response to a duplicate of your request also passes. So before you trust a verified
/// response:
///
/// - accept each [`VerifiedReadRpcResponse::yield_id`] only once,
/// - reject a response whose [`VerifiedReadRpcResponse::request_block_height`] is too old.
pub fn verify_read_rpc_response(
    request_args: &ReadRpcRequestArgs,
    response: &ReadRpcResponse,
) -> Result<VerifiedReadRpcResponse, VerifyForeignChainError> {
    let expected_values_hash = types::hash_expected_values(&request_args.expected_values)
        .map_err(|_| VerifyForeignChainError::FailedToComputeMsgHash)?;
    let expected_payload_hash = ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
        request: request_args.request.clone(),
        expected_values_hash,
        request_block_height: response.request_block_height,
        yield_id: response.yield_id,
        outcome: response.outcome,
    })
    .compute_msg_hash()
    .map_err(|_| VerifyForeignChainError::FailedToComputeMsgHash)?;

    super::verify_signed_payload_hash(
        expected_payload_hash,
        &response.payload_hash,
        &response.signature,
        &request_args.domain_public_key,
    )?;

    Ok(VerifiedReadRpcResponse {
        request_block_height: response.request_block_height,
        yield_id: response.yield_id,
        outcome: response.outcome,
    })
}

/// The signed fields of a [`ReadRpcResponse`] that [`verify_read_rpc_response`] accepted.
#[must_use = "check the outcome, the yield id and the block height"]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct VerifiedReadRpcResponse {
    request_block_height: BlockHeight,
    yield_id: YieldId,
    outcome: ReadRpcOutcome,
}

impl VerifiedReadRpcResponse {
    pub fn request_block_height(&self) -> BlockHeight {
        self.request_block_height
    }

    pub fn yield_id(&self) -> YieldId {
        self.yield_id
    }

    pub fn outcome(&self) -> ReadRpcOutcome {
        self.outcome
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::foreign_chain::test_fixtures::{self, Scheme};
    use near_mpc_contract_interface::types::{EvmTxId, Hash256};
    use rstest::rstest;

    #[derive(Clone, Copy)]
    struct SignedFields {
        request_block_height: BlockHeight,
        yield_id: YieldId,
        outcome: ReadRpcOutcome,
    }

    impl From<&ReadRpcResponse> for SignedFields {
        fn from(response: &ReadRpcResponse) -> Self {
            SignedFields {
                request_block_height: response.request_block_height,
                yield_id: response.yield_id,
                outcome: response.outcome,
            }
        }
    }

    fn request_args(scheme: Scheme) -> ReadRpcRequestArgs {
        ReadRpcRequestArgs {
            request: test_fixtures::ethereum_request(EvmTxId([0xab; 32])),
            domain_public_key: test_fixtures::domain_public_key(scheme),
            expected_values: test_fixtures::block_hash_values(Hash256([0xef; 32])),
        }
    }

    fn signed_fields() -> SignedFields {
        SignedFields {
            request_block_height: BlockHeight::new(1_000),
            yield_id: YieldId([0xcd; 32]),
            outcome: ReadRpcOutcome::Verified {},
        }
    }

    fn signed_response(
        scheme: Scheme,
        request_args: &ReadRpcRequestArgs,
        fields: SignedFields,
    ) -> ReadRpcResponse {
        let signed_hash = payload_hash(request_args, fields);
        ReadRpcResponse {
            signature: test_fixtures::sign(scheme, &signed_hash),
            payload_hash: signed_hash,
            request_block_height: fields.request_block_height,
            yield_id: fields.yield_id,
            outcome: fields.outcome,
        }
    }

    fn payload_hash(request_args: &ReadRpcRequestArgs, fields: SignedFields) -> Hash256 {
        ForeignTxSignPayload::V2(ForeignTxSignPayloadV2 {
            request: request_args.request.clone(),
            expected_values_hash: types::hash_expected_values(&request_args.expected_values)
                .unwrap(),
            request_block_height: fields.request_block_height,
            yield_id: fields.yield_id,
            outcome: fields.outcome,
        })
        .compute_msg_hash()
        .unwrap()
    }

    #[rstest]
    fn verify_read_rpc_response__should_accept_every_outcome(
        #[values(
            ReadRpcOutcome::Verified {},
            ReadRpcOutcome::Negative {},
            ReadRpcOutcome::Inconclusive {}
        )]
        outcome: ReadRpcOutcome,
        #[values(Scheme::Ed25519, Scheme::Secp256k1)] scheme: Scheme,
    ) {
        // Given
        let fields = SignedFields {
            outcome,
            ..signed_fields()
        };
        let response = signed_response(scheme, &request_args(scheme), fields);

        // When
        let result = verify_read_rpc_response(&request_args(scheme), &response);

        // Then
        assert_eq!(
            result,
            Ok(VerifiedReadRpcResponse {
                request_block_height: signed_fields().request_block_height,
                yield_id: signed_fields().yield_id,
                outcome,
            })
        );
    }

    #[rstest]
    #[case::request(|scheme| ReadRpcRequestArgs {
        request: test_fixtures::ethereum_request(EvmTxId([0x01; 32])),
        ..request_args(scheme)
    }, signed_fields())]
    #[case::expected_values(|scheme| ReadRpcRequestArgs {
        expected_values: test_fixtures::block_hash_values(Hash256([0x02; 32])),
        ..request_args(scheme)
    }, signed_fields())]
    #[case::domain_public_key(|scheme| ReadRpcRequestArgs {
        domain_public_key: test_fixtures::other_public_key(scheme),
        ..request_args(scheme)
    }, signed_fields())]
    #[case::request_block_height(request_args, SignedFields {
        request_block_height: BlockHeight::new(1_001),
        ..signed_fields()
    })]
    #[case::yield_id(request_args, SignedFields {
        yield_id: YieldId([0x02; 32]),
        ..signed_fields()
    })]
    #[case::outcome(request_args, SignedFields {
        outcome: ReadRpcOutcome::Negative {},
        ..signed_fields()
    })]
    fn verify_read_rpc_response__should_reject_a_changed_field(
        #[case] build_request_args: fn(Scheme) -> ReadRpcRequestArgs,
        #[case] changed_fields: SignedFields,
        #[values(Scheme::Ed25519, Scheme::Secp256k1)] scheme: Scheme,
    ) {
        // Given
        let original = signed_response(scheme, &request_args(scheme), signed_fields());
        let changed_request_args = build_request_args(scheme);
        let response = ReadRpcResponse {
            signature: original.signature,
            ..signed_response(scheme, &changed_request_args, changed_fields)
        };

        // When
        let result = verify_read_rpc_response(&changed_request_args, &response);

        // Then
        assert_eq!(
            result,
            Err(VerifyForeignChainError::SignatureVerificationFailed)
        );
    }

    #[rstest]
    #[case::payload_hash(|response| ReadRpcResponse {
        payload_hash: Hash256([0x03; 32]),
        ..response
    })]
    #[case::request_block_height(|response| ReadRpcResponse {
        request_block_height: BlockHeight::new(1_001),
        ..response
    })]
    #[case::yield_id(|response| ReadRpcResponse {
        yield_id: YieldId([0x02; 32]),
        ..response
    })]
    #[case::outcome(|response| ReadRpcResponse {
        outcome: ReadRpcOutcome::Negative {},
        ..response
    })]
    fn verify_read_rpc_response__should_reject_a_field_changed_after_signing(
        #[case] change_field: fn(ReadRpcResponse) -> ReadRpcResponse,
        #[values(Scheme::Ed25519, Scheme::Secp256k1)] scheme: Scheme,
    ) {
        // Given
        let response = change_field(signed_response(
            scheme,
            &request_args(scheme),
            signed_fields(),
        ));
        let expected_payload_hash =
            payload_hash(&request_args(scheme), SignedFields::from(&response));

        // When
        let result = verify_read_rpc_response(&request_args(scheme), &response);

        // Then
        assert_eq!(
            result,
            Err(VerifyForeignChainError::IncorrectPayloadSigned {
                got: response.payload_hash,
                expected: expected_payload_hash,
            })
        );
    }

    #[test]
    fn verify_read_rpc_response__should_reject_a_mismatched_signature_scheme() {
        // Given
        let response = signed_response(
            Scheme::Secp256k1,
            &request_args(Scheme::Ed25519),
            signed_fields(),
        );

        // When
        let result = verify_read_rpc_response(&request_args(Scheme::Ed25519), &response);

        // Then
        assert_eq!(
            result,
            Err(VerifyForeignChainError::UnexpectedSignatureScheme)
        );
    }
}
