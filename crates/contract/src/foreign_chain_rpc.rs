//! On-chain whitelist of RPC providers for foreign-chain transaction validation.
//! Each entry in a vote batch is a per-chain snapshot (provider list + RPC response
//! quorum); the chain's state is replaced once the protocol's signing threshold of
//! participants holds the same proposal.
//!
//! Pending votes are stored hash-only via [`Votes<V>`][crate::primitives::votes::Votes],
//! which is backed by lazy-loaded [`IterableMap`]s. The applied state lives in
//! `AllowedProviders` (also [`IterableMap`]-backed) and retains the full [`ChainEntry`]
//! content. The tipping voter always brings the proposal in as a call argument, so the
//! applied state is reconstructable from the call that crosses threshold — pending
//! state can stay hash-only without losing data on apply.

use std::collections::BTreeMap;

use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::types::{self as dtos, ForeignChain, ProviderConfig, ProviderId};
use near_mpc_sdk::foreign_chain::validation::{
    self, ChainEntryValidationError, ValidatedChainEntry,
};
use near_sdk::near;
use near_sdk::store::IterableMap;

use crate::errors::{Error, InvalidParameters};
use crate::primitives::proposal_hash::{Borsh, ProposalHash, Sha256, ToProposalHash};
use crate::primitives::thresholds::GovernanceThresholdParameters;
use crate::primitives::votes::Votes;
use crate::primitives::{key_state::AuthenticatedParticipantId, participants::Participants};
use crate::storage_keys::StorageKey;

impl From<ChainEntryValidationError> for Error {
    fn from(err: ChainEntryValidationError) -> Self {
        InvalidParameters::MalformedPayload {
            reason: err.to_string(),
        }
        .into()
    }
}

/// Contract-side [`ChainEntry`]. Mirrors [`dtos::ChainEntry`] in layout but enforces
/// validation rules at construction. The DTO type is the wire shape; this type is
/// what the contract stores and reasons about. Conversion is via
/// [`TryFrom<dtos::ChainEntry>`] (validates) and [`From<ChainEntry> for dtos::ChainEntry`]
/// (for view-fn return). Borsh layout matches the DTO so storage bytes are
/// interchangeable and pending-vote hashes agree across voters.
#[near(serializers=[borsh])]
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ChainEntry {
    providers: NonEmptyBTreeMap<ProviderId, ProviderConfig>,
    quorum: u64,
}

impl From<ValidatedChainEntry> for ChainEntry {
    fn from(entry: ValidatedChainEntry) -> ChainEntry {
        ChainEntry {
            providers: entry.providers().clone(),
            quorum: entry.quorum(),
        }
    }
}

impl TryFrom<dtos::ChainEntry> for ChainEntry {
    type Error = ChainEntryValidationError;

    fn try_from(entry: dtos::ChainEntry) -> Result<Self, Self::Error> {
        let validated_chain_entry = validation::validate_chain_entry(entry)?;
        Ok(validated_chain_entry.into())
    }
}

impl From<ChainEntry> for dtos::ChainEntry {
    fn from(entry: ChainEntry) -> Self {
        dtos::ChainEntry {
            providers: entry.providers,
            quorum: entry.quorum,
        }
    }
}

impl ToProposalHash for ChainEntry {
    type Serializer = Borsh;
    type Hasher = Sha256;
}

#[near(serializers=[borsh])]
#[derive(Debug)]
pub(crate) struct AllowedProviders {
    entries: IterableMap<ForeignChain, ChainEntry>,
}

impl Default for AllowedProviders {
    fn default() -> Self {
        Self {
            entries: IterableMap::new(StorageKey::AllowedForeignChainProvidersV1),
        }
    }
}

impl AllowedProviders {
    pub(crate) fn replace(&mut self, chain: ForeignChain, entry: ChainEntry) {
        self.entries.insert(chain, entry);
    }

    /// Owned clone of the whitelist as DTOs; required by `allowed_foreign_chain_providers`,
    /// which serializes the result across the contract boundary.
    pub fn snapshot(&self) -> BTreeMap<ForeignChain, dtos::ChainEntry> {
        self.entries
            .iter()
            .map(|(c, e)| (*c, e.clone().into()))
            .collect()
    }

    /// Whether `chain` is currently whitelisted (has a voted-in [`ChainEntry`]).
    pub fn is_whitelisted(&self, chain: &ForeignChain) -> bool {
        self.entries.contains_key(chain)
    }
}

#[near(serializers=[borsh])]
#[derive(Debug)]
pub struct ProviderVotes {
    pub pending: Votes<(AuthenticatedParticipantId, ForeignChain)>,
}

impl Default for ProviderVotes {
    fn default() -> Self {
        Self {
            pending: Votes::new(
                StorageKey::ForeignChainProviderVotesByVoterV1,
                StorageKey::ForeignChainProviderVotesByProposalV1,
            ),
        }
    }
}

impl ProviderVotes {
    pub fn retain(&mut self, current: &Participants) {
        self.pending
            .retain_votes(|(p, _)| current.is_participant(p));
    }

    /// Records `participant`'s vote for `(chain, hash)`. Returns `true` when `chain`
    /// crosses the signing threshold (stale rows from dropped participants don't count);
    /// on `true`, pending rows for `chain` are cleared and the caller must apply the
    /// new state.
    pub fn vote(
        &mut self,
        chain: ForeignChain,
        hash: ProposalHash,
        participant: AuthenticatedParticipantId,
        threshold_parameters: &GovernanceThresholdParameters,
    ) -> bool {
        let protocol_threshold = threshold_parameters.threshold();
        let participants = threshold_parameters.participants();
        let count = dtos::ParticipantCount::from_len(
            self.pending
                .vote((participant, chain), hash)
                .count_for(|(p, c)| *c == chain && participants.is_participant(p)),
        );
        if protocol_threshold.is_met_by(count) {
            // Drop ALL pending rows for this chain regardless of which proposal
            // they held — matches the previous `clear_chain` semantics.
            self.pending.retain_votes(|(_, c)| *c != chain);
            true
        } else {
            false
        }
    }
}

#[near(serializers=[borsh])]
#[derive(Debug, Default)]
pub struct ForeignChainRpcWhitelist {
    pub(crate) entries: AllowedProviders,
    pub(crate) votes: ProviderVotes,
}

impl ForeignChainRpcWhitelist {
    /// Record `participant`'s votes; replace each chain's state once
    /// `protocol_threshold` participants hold the same canonical `(providers, quorum)`
    /// pair. `protocol_threshold` is the protocol's signing threshold (the same one
    /// that gates threshold signatures), not to be confused with `ChainEntry.quorum`,
    /// which is the RPC response quorum nodes use when querying the listed providers.
    ///
    /// The input batch is a `NonEmptyBTreeMap<ForeignChain, ChainEntry>`, so two
    /// invariants are enforced at deserialize time and don't need to be re-checked
    /// here: the batch is non-empty, and each chain appears at most once.
    ///
    /// Returns the chains applied this call.
    pub fn vote(
        &mut self,
        participant: AuthenticatedParticipantId,
        votes: NonEmptyBTreeMap<ForeignChain, dtos::ChainEntry>,
        threshold_parameters: &GovernanceThresholdParameters,
    ) -> Result<Vec<ForeignChain>, Error> {
        let mut applied: Vec<ForeignChain> = Vec::new();
        let votes: BTreeMap<ForeignChain, dtos::ChainEntry> = votes.into();
        for (chain, entry) in votes {
            let entry: ChainEntry = entry.try_into()?;
            let hash = entry.to_proposal_hash();
            if self
                .votes
                .vote(chain, hash, participant.clone(), threshold_parameters)
            {
                self.entries.replace(chain, entry);
                applied.push(chain);
            }
        }
        Ok(applied)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::primitives::{key_state::AuthenticatedParticipantId, test_utils};
    use mpc_primitives::GovernanceThreshold;
    use near_mpc_contract_interface::types::{AuthScheme, ChainRouting};
    use rand::{SeedableRng, rngs::StdRng};
    use std::assert_matches;

    /// Build a [`GovernanceThresholdParameters`] for tests, bypassing the relative-threshold
    /// validation so tests can express edge-case combinations (e.g. the stale-votes
    /// test deliberately uses a threshold > current participant count to assert
    /// the count_for predicate filters out non-participant rows).
    fn tp(participants: &Participants, n: u64) -> GovernanceThresholdParameters {
        GovernanceThresholdParameters::new_unvalidated(
            participants.clone(),
            GovernanceThreshold::new(n),
        )
    }

    fn provider(id: &str) -> (ProviderId, ProviderConfig) {
        (
            ProviderId(id.to_string()),
            ProviderConfig {
                base_url: format!("https://{id}.example.com"),
                auth_scheme: AuthScheme::None,
                chain_routing: ChainRouting::Embedded,
            },
        )
    }

    /// Build a [`dtos::ChainEntry`] from a list of provider id stubs and a quorum.
    fn chain_entry(ids: &[&str], quorum: u64) -> dtos::ChainEntry {
        let providers: BTreeMap<ProviderId, ProviderConfig> =
            ids.iter().map(|id| provider(id)).collect();
        dtos::ChainEntry {
            providers: NonEmptyBTreeMap::try_from(providers)
                .expect("test setup: providers must be non-empty"),
            quorum,
        }
    }

    /// Build a single-chain vote batch wrapped in [`NonEmptyBTreeMap`].
    fn single_chain_votes(
        chain: ForeignChain,
        ids: &[&str],
        quorum: u64,
    ) -> NonEmptyBTreeMap<ForeignChain, dtos::ChainEntry> {
        NonEmptyBTreeMap::new(chain, chain_entry(ids, quorum))
    }

    /// Build a multi-chain vote batch wrapped in [`NonEmptyBTreeMap`].
    fn votes_from(
        entries: impl IntoIterator<Item = (ForeignChain, dtos::ChainEntry)>,
    ) -> NonEmptyBTreeMap<ForeignChain, dtos::ChainEntry> {
        let map: BTreeMap<_, _> = entries.into_iter().collect();
        NonEmptyBTreeMap::try_from(map).expect("test setup: batch must be non-empty")
    }

    fn assert_malformed(err: Error, reason_substring: &str) {
        match err {
            Error::InvalidParameters(InvalidParameters::MalformedPayload { reason }) => {
                assert!(
                    reason.contains(reason_substring),
                    "expected reason to contain {reason_substring:?}, got {reason:?}",
                );
            }
            other => panic!("expected MalformedPayload, got {other:?}"),
        }
    }

    fn stored_entry(
        wl: &ForeignChainRpcWhitelist,
        chain: ForeignChain,
    ) -> Option<dtos::ChainEntry> {
        wl.entries.snapshot().get(&chain).cloned()
    }

    /// Total voters with a pending vote across all chains/proposals.
    fn pending_voter_count(wl: &ForeignChainRpcWhitelist) -> usize {
        wl.votes.pending.all().values().map(|s| s.len()).sum()
    }

    /// Does `voter` currently hold any pending vote at all?
    fn has_pending_vote(
        wl: &ForeignChainRpcWhitelist,
        voter: &(AuthenticatedParticipantId, ForeignChain),
    ) -> bool {
        wl.votes.pending.all().values().any(|s| s.contains(voter))
    }

    /// The [`ProposalHash`] that `voter` is currently holding (if any).
    fn pending_proposal_hash_for(
        wl: &ForeignChainRpcWhitelist,
        voter: &(AuthenticatedParticipantId, ForeignChain),
    ) -> Option<ProposalHash> {
        wl.votes
            .pending
            .all()
            .into_iter()
            .find_map(|(h, set)| set.contains(voter).then_some(h))
    }

    #[test]
    fn vote__should_apply_chain_when_all_participants_match() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();

        // When
        let applied_p0 = wl
            .vote(
                auth_ids[0].clone(),
                single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
                &tp(&participants, 2),
            )
            .unwrap();
        assert!(
            applied_p0.is_empty(),
            "first vote can't reach threshold alone"
        );
        assert!(stored_entry(&wl, ForeignChain::Ethereum).is_none());
        assert_eq!(pending_voter_count(&wl), 1);

        let applied_p1 = wl
            .vote(
                auth_ids[1].clone(),
                single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
                &tp(&participants, 2),
            )
            .unwrap();
        assert_eq!(applied_p1, vec![ForeignChain::Ethereum]);

        // Then
        let stored = stored_entry(&wl, ForeignChain::Ethereum).unwrap();
        assert_eq!(stored.providers.len(), 1);
        assert!(
            stored
                .providers
                .contains_key(&ProviderId("alchemy".to_string()))
        );
        assert_eq!(stored.quorum, 1);
        assert_eq!(pending_voter_count(&wl), 0);
    }

    #[test]
    fn vote__should_canonicalize_provider_order_for_threshold_comparison() {
        let mut rng = StdRng::seed_from_u64(42);
        // Two participants submit the same logical set in different orders.
        // Given
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();

        // When
        wl.vote(
            auth_ids[0].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy", "ankr"], 1),
            &tp(&participants, 2),
        )
        .unwrap();
        wl.vote(
            auth_ids[1].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["ankr", "alchemy"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // Then
        let stored = stored_entry(&wl, ForeignChain::Ethereum).unwrap();
        assert_eq!(stored.providers.len(), 2);
    }

    #[test]
    fn vote__should_apply_chains_independently() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();

        // When: both participants agree on Ethereum, disagree on Polygon.
        let applied_p0 = wl
            .vote(
                auth_ids[0].clone(),
                votes_from([
                    (ForeignChain::Ethereum, chain_entry(&["alchemy"], 1)),
                    (ForeignChain::Polygon, chain_entry(&["ankr"], 1)),
                ]),
                &tp(&participants, 2),
            )
            .unwrap();
        assert!(
            applied_p0.is_empty(),
            "first vote can't reach threshold alone"
        );
        let applied_p1 = wl
            .vote(
                auth_ids[1].clone(),
                votes_from([
                    (ForeignChain::Ethereum, chain_entry(&["alchemy"], 1)),
                    (ForeignChain::Polygon, chain_entry(&["infura"], 1)),
                ]),
                &tp(&participants, 2),
            )
            .unwrap();

        // Then: Ethereum applied; Polygon did not (different providers proposed).
        assert_eq!(applied_p1, vec![ForeignChain::Ethereum]);
        assert!(stored_entry(&wl, ForeignChain::Ethereum).is_some());
        assert!(stored_entry(&wl, ForeignChain::Polygon).is_none());
        // Pending should only contain Polygon votes (Ethereum was cleared on apply).
        for voter_set in wl.votes.pending.all().values() {
            for (_, chain) in voter_set {
                assert_eq!(*chain, ForeignChain::Polygon);
            }
        }
    }

    #[test]
    fn vote__should_overwrite_only_mentioned_chain_slots_on_recast() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let p0 = auth_ids[0].clone();
        wl.vote(
            p0.clone(),
            single_chain_votes(ForeignChain::Polygon, &["ankr"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // When
        wl.vote(
            p0.clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // Then
        assert!(has_pending_vote(&wl, &(p0.clone(), ForeignChain::Polygon)));
        assert!(has_pending_vote(&wl, &(p0, ForeignChain::Ethereum)));
    }

    #[test]
    fn vote__should_overwrite_same_chain_slot_with_latest_proposal() {
        // Given: p0 has voted Polygon with providers=[alchemy], response quorum=1.
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let p0 = auth_ids[0].clone();
        wl.vote(
            p0.clone(),
            single_chain_votes(ForeignChain::Polygon, &["alchemy"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // When: p0 re-votes Polygon with a different proposal
        // (providers=[ankr, drpc], response quorum=2).
        wl.vote(
            p0.clone(),
            single_chain_votes(ForeignChain::Polygon, &["ankr", "drpc"], 2),
            &tp(&participants, 2),
        )
        .unwrap();

        // Then: exactly one pending row for (p0, Polygon), holding the SECOND proposal.
        // Since pending votes are hash-only, verify by comparing the stored
        // ProposalHash against the hash of the freshly-canonicalized expected entry.
        let voters_for_p0_polygon = wl
            .votes
            .pending
            .all()
            .into_iter()
            .filter(|(_, set)| set.contains(&(p0.clone(), ForeignChain::Polygon)))
            .count();
        assert_eq!(voters_for_p0_polygon, 1);

        let expected_entry: ChainEntry = chain_entry(&["ankr", "drpc"], 2).try_into().unwrap();
        let expected_hash = expected_entry.to_proposal_hash();
        let actual_hash = pending_proposal_hash_for(&wl, &(p0, ForeignChain::Polygon))
            .expect("expected pending row for (p0, Polygon)");
        assert_eq!(actual_hash, expected_hash);
    }

    #[test]
    fn vote__should_replace_full_chain_state_on_apply() {
        // Given: chain currently holds [alchemy, ankr].
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        wl.vote(
            auth_ids[0].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy", "ankr"], 1),
            &tp(&participants, 2),
        )
        .unwrap();
        wl.vote(
            auth_ids[1].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy", "ankr"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // When: both vote a new state [drpc] (alchemy + ankr both removed in one move).
        wl.vote(
            auth_ids[0].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["drpc"], 1),
            &tp(&participants, 2),
        )
        .unwrap();
        wl.vote(
            auth_ids[1].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["drpc"], 1),
            &tp(&participants, 2),
        )
        .unwrap();

        // Then: full snapshot replaced — only drpc remains.
        let stored = stored_entry(&wl, ForeignChain::Ethereum).unwrap();
        assert_eq!(stored.providers.len(), 1);
        assert!(
            stored
                .providers
                .contains_key(&ProviderId("drpc".to_string()))
        );
    }

    #[test]
    fn vote__should_return_err_on_zero_quorum() {
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let err = wl
            .vote(
                auth_ids[0].clone(),
                single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 0),
                &tp(&participants, 2),
            )
            .unwrap_err();
        assert_malformed(err, "quorum must be >= 1");
    }

    #[test]
    fn vote__should_return_err_on_quorum_exceeding_providers_len() {
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let err = wl
            .vote(
                auth_ids[0].clone(),
                single_chain_votes(ForeignChain::Ethereum, &["alchemy", "ankr"], 3),
                &tp(&participants, 2),
            )
            .unwrap_err();
        assert_malformed(err, "exceeds providers.len()");
    }

    #[test]
    fn vote__should_return_err_on_path_segment_with_slash() {
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let bad = (
            ProviderId("ankr".to_string()),
            ProviderConfig {
                base_url: "https://rpc.ankr.com".to_string(),
                auth_scheme: AuthScheme::None,
                chain_routing: ChainRouting::PathSegment {
                    segment: "eth/sepolia".to_string(),
                },
            },
        );
        let err = wl
            .vote(
                auth_ids[0].clone(),
                NonEmptyBTreeMap::new(
                    ForeignChain::Ethereum,
                    dtos::ChainEntry {
                        providers: NonEmptyBTreeMap::new(bad.0, bad.1),
                        quorum: 1,
                    },
                ),
                &tp(&participants, 2),
            )
            .unwrap_err();
        assert_malformed(err, "PathSegment");
    }

    #[test]
    fn vote__should_return_err_on_query_param_name_colliding_with_auth_query() {
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let bad = (
            ProviderId("drpc".to_string()),
            ProviderConfig {
                base_url: "https://lb.drpc.org/ogrpc".to_string(),
                auth_scheme: AuthScheme::Query {
                    name: "key".to_string(),
                },
                chain_routing: ChainRouting::QueryParam {
                    name: "key".to_string(),
                    value: "ethereum".to_string(),
                },
            },
        );
        let err = wl
            .vote(
                auth_ids[0].clone(),
                NonEmptyBTreeMap::new(
                    ForeignChain::Ethereum,
                    dtos::ChainEntry {
                        providers: NonEmptyBTreeMap::new(bad.0, bad.1),
                        quorum: 1,
                    },
                ),
                &tp(&participants, 2),
            )
            .unwrap_err();
        assert_malformed(err, "QueryParam.name collides");
    }

    #[test]
    fn vote__should_accept_non_colliding_query_param_and_auth_query() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(2, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let drpc = || {
            (
                ProviderId("drpc".to_string()),
                ProviderConfig {
                    base_url: "https://lb.drpc.org/ogrpc".to_string(),
                    auth_scheme: AuthScheme::Query {
                        name: "dkey".to_string(),
                    },
                    chain_routing: ChainRouting::QueryParam {
                        name: "network".to_string(),
                        value: "ethereum".to_string(),
                    },
                },
            )
        };

        // When: two participants vote the same well-formed entry.
        let drpc_votes = || {
            let (id, config) = drpc();
            NonEmptyBTreeMap::new(
                ForeignChain::Ethereum,
                dtos::ChainEntry {
                    providers: NonEmptyBTreeMap::new(id, config),
                    quorum: 1,
                },
            )
        };
        wl.vote(auth_ids[0].clone(), drpc_votes(), &tp(&participants, 2))
            .unwrap();
        wl.vote(auth_ids[1].clone(), drpc_votes(), &tp(&participants, 2))
            .unwrap();

        // Then: applied, stored entry preserves the routing + auth shapes.
        let stored = stored_entry(&wl, ForeignChain::Ethereum).unwrap();
        assert_eq!(stored.providers.len(), 1);
        let (_, stored_drpc) = stored.providers.iter().next().unwrap();
        assert_matches!(
            stored_drpc.chain_routing,
            ChainRouting::QueryParam { ref name, .. } if name == "network"
        );
        assert_matches!(
            stored_drpc.auth_scheme,
            AuthScheme::Query { ref name } if name == "dkey"
        );
    }

    #[test]
    fn vote__should_not_count_stale_non_participant_votes() {
        // Given: 3 participants; p0 and p1 each vote the same proposal — chain
        // hasn't applied yet (count = 2, threshold = 3).
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(3, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        wl.vote(
            auth_ids[0].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
            &tp(&participants, 3),
        )
        .unwrap();
        wl.vote(
            auth_ids[1].clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
            &tp(&participants, 3),
        )
        .unwrap();
        assert!(stored_entry(&wl, ForeignChain::Ethereum).is_none());

        // When: the participant set shrinks to drop p0 and p1, but
        // `retain` is NOT called (simulating a missed `clean_tee_status`).
        // p2 (still a participant in the smaller set) casts the same vote.
        let smaller = participants.subset(2..3);
        let applied = wl
            .vote(
                auth_ids[2].clone(),
                single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
                &tp(&smaller, 3),
            )
            .unwrap();

        // Then: chain still does NOT apply because p0/p1's stale rows are
        // filtered out of the count_for predicate — only p2's vote (count = 1)
        // is counted against threshold = 3.
        assert!(applied.is_empty());
        assert!(stored_entry(&wl, ForeignChain::Ethereum).is_none());
    }

    #[test]
    fn clean_non_participant_votes__should_drop_stale_votes() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (participants, auth_ids) = test_utils::gen_authenticated_participants(3, &mut rng);
        let mut wl = ForeignChainRpcWhitelist::default();
        let p0 = auth_ids[0].clone();
        let p1 = auth_ids[1].clone();
        wl.vote(
            p0.clone(),
            single_chain_votes(ForeignChain::Ethereum, &["alchemy"], 1),
            &tp(&participants, 3),
        )
        .unwrap();
        wl.vote(
            p1.clone(),
            single_chain_votes(ForeignChain::Polygon, &["ankr"], 1),
            &tp(&participants, 3),
        )
        .unwrap();

        // When
        let smaller = participants.subset(1..3);
        wl.votes.retain(&smaller);

        // Then
        assert!(!has_pending_vote(&wl, &(p0, ForeignChain::Ethereum)));
        assert!(has_pending_vote(&wl, &(p1, ForeignChain::Polygon)));
    }
}
