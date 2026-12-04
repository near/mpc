use std::collections::HashSet;
use std::time::Duration;

use anyhow::Context;
use near_mpc_contract_interface::types as dtos;
use threshold_signatures::ecdsa::Signature;
use threshold_signatures::frost_secp256k1::VerifyingKey;
use tokio::time;

use crate::network::wire_format::VerifyForeignTxTaskId;
use crate::network::{MeshNetworkClient, NetworkTaskChannel};
use crate::primitives::{ParticipantId, UniqueId};
use crate::protocol_version::NetworkProtocolVersion;
use crate::providers::ecdsa::TripleStorage;
use crate::providers::ecdsa::triple::{self, PairedTriple};
use crate::providers::verify_foreign_tx::VerifyForeignTxProvider;
use crate::types::{ReadRpcId, ReadRpcRequest, SignatureRequest};

// TODO(#5457): lead read_rpc requests with this computation.
#[expect(dead_code, reason = "the read_rpc leader is not wired yet")]
pub(crate) trait ComputeReadRpcSignature {
    fn compute_read_rpc_signature(
        &self,
        request: &ReadRpcRequest,
        outcome: dtos::ReadRpcOutcome,
        sign_request: SignatureRequest,
    ) -> impl Future<Output = anyhow::Result<(Signature, VerifyingKey)>> + Send;
}

impl ComputeReadRpcSignature for VerifyForeignTxProvider {
    async fn compute_read_rpc_signature(
        &self,
        request: &ReadRpcRequest,
        outcome: dtos::ReadRpcOutcome,
        sign_request: SignatureRequest,
    ) -> anyhow::Result<(Signature, VerifyingKey)> {
        let ecdsa = &self.ecdsa_signature_provider;
        let chain = request.request.chain();
        let chain_supporters = self
            .supporters_by_foreign_chain
            .borrow()
            .get(&chain)
            .cloned()
            .unwrap_or_default();
        anyhow::ensure!(
            chain_supporters.contains(&ecdsa.my_participant_id()),
            "the contract does not list this node as a supporter of {chain:?}"
        );
        let keyshare = ecdsa.keyshare(request.domain_id)?;
        let triple_store = ecdsa.triple_store_for_t(keyshare.reconstruction_threshold)?;
        let attempt_timeout = Duration::from_secs(self.config.read_rpc.attempt_timeout_sec.get());
        let (channel, triples) = start_read_rpc_computation(
            ecdsa.network_client(),
            triple_store.as_ref(),
            &chain_supporters,
            StartParameters {
                id: request.id,
                outcome,
                attempt_timeout,
            },
        )
        .await?;
        time::timeout(
            attempt_timeout,
            ecdsa.make_online_presign_signature_leader_given_parameters(
                sign_request,
                keyshare,
                triples,
                channel,
            ),
        )
        .await
        .with_context(|| format!("read_rpc computation for request {} timed out", request.id))?
    }
}

pub(crate) trait TakeOwnedAsset {
    type Asset: Send;

    /// Waits for an owned asset whose participants are all in `eligible`.
    fn take_owned_asset(
        &self,
        eligible: Vec<ParticipantId>,
    ) -> impl Future<Output = (UniqueId, Self::Asset)> + Send;

    fn participants(asset: &Self::Asset) -> Vec<ParticipantId>;
}

impl TakeOwnedAsset for TripleStorage {
    type Asset = PairedTriple;

    async fn take_owned_asset(&self, eligible: Vec<ParticipantId>) -> (UniqueId, PairedTriple) {
        self.take_owned_matching(eligible).await
    }

    fn participants(triples: &PairedTriple) -> Vec<ParticipantId> {
        triple::participants_from_triples(&triples.0, &triples.1)
    }
}

struct StartParameters {
    id: ReadRpcId,
    outcome: dtos::ReadRpcOutcome,
    attempt_timeout: Duration,
}

/// Takes an asset whose participants all support the chain and can parse a `read_rpc` Start,
/// then sends the Start. The attempt deadline bounds the wait for the asset.
async fn start_read_rpc_computation<Store: TakeOwnedAsset>(
    client: &MeshNetworkClient,
    store: &Store,
    chain_supporters: &HashSet<ParticipantId>,
    start: StartParameters,
) -> anyhow::Result<(NetworkTaskChannel, Store::Asset)> {
    let eligible = chain_supporters
        .iter()
        .copied()
        .filter(|participant| parses_read_rpc_starts(client, *participant))
        .collect();
    let (paired_triple_id, asset) =
        time::timeout(start.attempt_timeout, store.take_owned_asset(eligible))
            .await
            .with_context(|| {
                format!(
                    "timed out waiting for an asset for read_rpc request {}",
                    start.id
                )
            })?;
    let participants = Store::participants(&asset);
    anyhow::ensure!(
        participants
            .iter()
            .all(|participant| parses_read_rpc_starts(client, *participant)),
        "an asset participant disconnected or does not support Dec2026"
    );
    let channel = client.new_channel_for_task(
        VerifyForeignTxTaskId::ReadRpc {
            id: start.id,
            paired_triple_id,
            outcome: start.outcome,
        },
        participants,
    )?;
    Ok((channel, asset))
}

/// [`MeshNetworkClient::new_channel_for_task`] fails at the first peer below
/// [`NetworkProtocolVersion::Dec2026`]. Earlier peers in the list already received the Start.
/// No abort follows.
fn parses_read_rpc_starts(client: &MeshNetworkClient, participant: ParticipantId) -> bool {
    client
        .peer_network_protocol_version(participant)
        .is_some_and(|version| version.supports(NetworkProtocolVersion::Dec2026))
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
