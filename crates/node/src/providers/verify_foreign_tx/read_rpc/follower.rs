use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use foreign_chain_inspector::ConclusiveOutcome;
use mpc_primitives::domain::DomainId;
use near_mpc_contract_interface::types::ReadRpcOutcome;
use tokio::sync::watch;
use tokio::time::Instant;

use super::inspection::{self, InspectReadRpc};
use super::open_requests::{LatestInspection, MAX_WAIT_FOR_INSPECTION, OpenReadRpcRequests};
use super::sign_request;
use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::metrics;
use crate::network::NetworkTaskChannel;
use crate::network::computation::MpcLeaderCentricComputation;
use crate::primitives::{ParticipantId, UniqueId};
use crate::providers::EcdsaSignatureProvider;
use crate::providers::ecdsa::TripleStorage;
use crate::providers::ecdsa::triple::{self, PairedTriple};
use crate::providers::verify_foreign_tx::VerifyForeignTxProvider;
use crate::types::{ReadRpcId, ReadRpcRequest, SignatureRequest};

impl VerifyForeignTxProvider {
    pub(crate) async fn make_read_rpc_follower(
        self: Arc<Self>,
        channel: NetworkTaskChannel,
        id: ReadRpcId,
        paired_triple_id: UniqueId,
        outcome: ReadRpcOutcome,
    ) -> anyhow::Result<()> {
        let attempt_timeout = Duration::from_secs(self.config.read_rpc.attempt_timeout_sec.get());
        let start = ReadRpcStart {
            id,
            sender: channel.sender().get_leader(),
            participants: channel.participants().to_vec(),
            paired_triple_id,
            outcome,
        };
        FollowReadRpc {
            provider: self,
            start,
        }
        .perform_leader_centric_computation(channel, attempt_timeout)
        .await
    }
}

/// Every error sends an abort to the leader via [`MpcLeaderCentricComputation`].
struct FollowReadRpc {
    provider: Arc<VerifyForeignTxProvider>,
    start: ReadRpcStart,
}

#[async_trait::async_trait]
impl MpcLeaderCentricComputation<()> for FollowReadRpc {
    async fn compute(self, channel: &mut NetworkTaskChannel) -> anyhow::Result<()> {
        let provider = &self.provider;
        let ecdsa_signature_provider = provider.ecdsa_signature_provider.as_ref();
        let inspector = provider.read_rpc_inspector();
        let follower = ReadRpcFollower {
            open_requests: &provider.open_read_rpc_requests,
            inspector: &inspector,
            supporters_by_foreign_chain: &provider.supporters_by_foreign_chain,
            triple_stores: ecdsa_signature_provider,
        };
        let AcceptedStart {
            triples,
            sign_request,
        } = follow_read_rpc(&follower, &self.start).await?;
        ecdsa_signature_provider
            .sign_online_presign_as_follower(channel, sign_request, triples)
            .await
    }

    fn leader_waits_for_success(&self) -> bool {
        false
    }
}

struct ReadRpcStart {
    id: ReadRpcId,
    sender: ParticipantId,
    participants: Vec<ParticipantId>,
    paired_triple_id: UniqueId,
    outcome: ReadRpcOutcome,
}

struct ReadRpcFollower<'follower, Inspector, TripleStores> {
    open_requests: &'follower OpenReadRpcRequests,
    inspector: &'follower Inspector,
    supporters_by_foreign_chain: &'follower watch::Receiver<SupportersByForeignChain>,
    triple_stores: &'follower TripleStores,
}

trait FindTripleStore {
    fn find_triple_store(&self, domain_id: DomainId) -> anyhow::Result<DomainTripleStore>;
}

struct DomainTripleStore {
    store: Arc<TripleStorage>,
    reconstruction_threshold: usize,
}

impl FindTripleStore for EcdsaSignatureProvider {
    fn find_triple_store(&self, domain_id: DomainId) -> anyhow::Result<DomainTripleStore> {
        let threshold = self.keyshare(domain_id)?.reconstruction_threshold;
        Ok(DomainTripleStore {
            store: self.triple_store_for_t(threshold)?,
            reconstruction_threshold: threshold.value().try_into()?,
        })
    }
}

struct AcceptedStart {
    triples: PairedTriple,
    sign_request: SignatureRequest,
}

/// Checks a Start and compares its outcome with the node outcome. Every error is a refusal or an
/// abstention. The follower takes its share of the asset after the owner, duplicate and count
/// checks. From then on, a refusal or an abstention uses up the share. After that, it checks that
/// the listed participants are exactly the owner and borrowers.
async fn follow_read_rpc(
    follower: &ReadRpcFollower<'_, impl InspectReadRpc, impl FindTripleStore>,
    start: &ReadRpcStart,
) -> anyhow::Result<AcceptedStart> {
    let request = follower
        .open_requests
        .wait_for_open_request(start.id)
        .await
        .context("the read_rpc request is not open")?;
    ensure_sender_supports_chain(follower.supporters_by_foreign_chain, &request, start.sender)?;
    let sign_request = sign_request::build_read_rpc_sign_request(&request, start.outcome)?;
    let triples = take_asset_share(follower.triple_stores, request.domain_id, start)?;
    ensure_outcome_matches(follower, &request, start.outcome).await?;
    Ok(AcceptedStart {
        triples,
        sign_request,
    })
}

fn ensure_sender_supports_chain(
    supporters_by_foreign_chain: &watch::Receiver<SupportersByForeignChain>,
    request: &ReadRpcRequest,
    sender: ParticipantId,
) -> anyhow::Result<()> {
    let chain = request.request.chain();
    let supports = supporters_by_foreign_chain
        .borrow()
        .get(&chain)
        .is_some_and(|supporters| supporters.contains(&sender));
    anyhow::ensure!(
        supports,
        "participant {sender} does not support {chain:?} in the contract"
    );
    Ok(())
}

/// The network layer rejects unknown participants and lists missing the sender or this node.
/// Ownership checks run before taking the share. A sender can only spend its own asset. Taking the
/// share fails unless this node is a borrower.
fn take_asset_share(
    triple_stores: &impl FindTripleStore,
    domain_id: DomainId,
    start: &ReadRpcStart,
) -> anyhow::Result<PairedTriple> {
    let DomainTripleStore {
        store,
        reconstruction_threshold,
    } = triple_stores.find_triple_store(domain_id)?;
    let listed: BTreeSet<ParticipantId> = start.participants.iter().copied().collect();
    anyhow::ensure!(
        listed.len() == start.participants.len(),
        "the Start lists a duplicate participant"
    );
    triple::validate_paired_triple_request(
        start.sender,
        start.paired_triple_id,
        listed.len(),
        reconstruction_threshold,
        &metrics::MPC_NUM_BAD_PEER_ONLINE_PRESIGN_REQUESTS,
        domain_id,
    )?;
    let triples = store.take_unowned(start.paired_triple_id)?;
    let owner_and_borrowers: BTreeSet<ParticipantId> =
        triple::participants_from_triples(&triples.0, &triples.1)
            .into_iter()
            .collect();
    anyhow::ensure!(
        listed == owner_and_borrowers,
        "the Start lists {listed:?} but the asset belongs to {owner_and_borrowers:?}"
    );
    Ok(triples)
}

async fn ensure_outcome_matches(
    follower: &ReadRpcFollower<'_, impl InspectReadRpc, impl FindTripleStore>,
    request: &ReadRpcRequest,
    outcome: ReadRpcOutcome,
) -> anyhow::Result<()> {
    let open_requests = follower.open_requests;
    let latest = match open_requests.latest_inspection(request.id) {
        Some(LatestInspection::Pending) => {
            let deadline = Instant::now() + MAX_WAIT_FOR_INSPECTION;
            open_requests
                .wait_for_inspection(request.id, deadline)
                .await
        }
        latest => latest,
    }
    .context("the read_rpc request is not open")?;
    if latest_outcome_matches(latest, outcome) {
        return Ok(());
    }
    let new_outcome =
        inspection::inspect_and_keep_outcome(follower.inspector, follower.open_requests, request)
            .await?;
    anyhow::ensure!(
        ReadRpcOutcome::from(new_outcome) == outcome,
        "this node found {new_outcome:?} but the Start is for {outcome:?}"
    );
    Ok(())
}

/// The node keeps only conclusive outcomes, so an inconclusive Start never matches here.
fn latest_outcome_matches(latest: LatestInspection, outcome: ReadRpcOutcome) -> bool {
    matches!(
        (latest, outcome),
        (
            LatestInspection::Conclusive(ConclusiveOutcome::Verified),
            ReadRpcOutcome::Verified {}
        ) | (
            LatestInspection::Conclusive(ConclusiveOutcome::Negative),
            ReadRpcOutcome::Negative {}
        )
    )
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests;
