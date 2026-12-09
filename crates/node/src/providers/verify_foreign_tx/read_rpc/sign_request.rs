use near_mpc_contract_interface::types::{self as dtos, ECDSA_PAYLOAD_SIZE_BYTES, Payload, Tweak};

use crate::types::{ReadRpcRequest, SignatureId, SignatureRequest};

/// Builds the message a `read_rpc` computation signs for `outcome`. Every signer builds it from
/// its own indexed `request`, so a computation fixes only the outcome.
pub(crate) fn build_read_rpc_sign_request(
    request: &ReadRpcRequest,
    outcome: dtos::ReadRpcOutcome,
) -> anyhow::Result<SignatureRequest> {
    let payload = dtos::ForeignTxSignPayload::V2(dtos::ForeignTxSignPayloadV2 {
        request: request.request.clone(),
        expected_values_hash: dtos::hash_expected_values(&request.expected_values)?,
        request_block_height: request.request_block_height,
        yield_id: request.yield_id,
        outcome,
    });
    let msg_hash: [u8; ECDSA_PAYLOAD_SIZE_BYTES] = payload.compute_msg_hash()?.into();
    Ok(SignatureRequest {
        id: SignatureId::from(request.id),
        receipt_id: request.receipt_id,
        payload: Payload::Ecdsa(msg_hash.into()),
        tweak: Tweak::new([0u8; 32]),
        timestamp_nanosec: request.timestamp_nanosec,
        domain: request.domain_id,
    })
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::providers::verify_foreign_tx::read_rpc::testing;

    #[rstest]
    #[case::verified(dtos::ReadRpcOutcome::Verified {})]
    #[case::negative(dtos::ReadRpcOutcome::Negative {})]
    #[case::inconclusive(dtos::ReadRpcOutcome::Inconclusive {})]
    fn build_read_rpc_sign_request__should_build_the_request_from_the_v2_payload_hash(
        #[case] outcome: dtos::ReadRpcOutcome,
    ) {
        // Given
        let request = testing::read_rpc_request(1, 2, "0x01");
        let payload = dtos::ForeignTxSignPayload::V2(dtos::ForeignTxSignPayloadV2 {
            request: request.request.clone(),
            expected_values_hash: dtos::hash_expected_values(&request.expected_values).unwrap(),
            request_block_height: request.request_block_height,
            yield_id: request.yield_id,
            outcome,
        });
        let expected_hash: [u8; ECDSA_PAYLOAD_SIZE_BYTES] =
            payload.compute_msg_hash().unwrap().into();

        // When
        let sign_request = build_read_rpc_sign_request(&request, outcome).unwrap();

        // Then
        let expected = SignatureRequest {
            id: SignatureId::from(request.id),
            receipt_id: request.receipt_id,
            payload: Payload::Ecdsa(expected_hash.into()),
            tweak: Tweak::new([0u8; 32]),
            timestamp_nanosec: request.timestamp_nanosec,
            domain: request.domain_id,
        };
        assert_eq!(sign_request, expected);
    }
}
