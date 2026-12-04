use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use mpc_node_config::ReadRpcConfig;
use mpc_primitives::ReconstructionThreshold;
use mpc_primitives::domain::DomainId;
use near_mpc_contract_interface::types::ReadRpcOutcome;
use rand::{SeedableRng, rngs::StdRng};
use tempfile::TempDir;
use tokio::sync::watch;

use super::super as follower;
use super::super::{
    DomainTripleStore, FindTripleStore, ReadRpcFollower, ReadRpcStart, inspection, sign_request,
};
use crate::assets::test_utils;
use crate::db::SecretDB;
use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::network;
use crate::primitives::{ParticipantId, UniqueId};
use crate::providers::ecdsa::TripleStorage;
use crate::providers::verify_foreign_tx::read_rpc::node_outcome::NodeOutcome;
use crate::providers::verify_foreign_tx::read_rpc::open_requests::OpenReadRpcRequests;
use crate::providers::verify_foreign_tx::read_rpc::testing::{
    self, FakeInspector, Inspection, START_HEIGHT, TestChain,
};
use crate::requests::queue::REQUEST_EXPIRATION_BLOCKS;
use crate::types::{ReadRpcRequest, SignatureRequest};

/// [`test_utils::make_triple`] deals triples for this threshold only.
const THRESHOLD: usize = 3;
pub(crate) const LEADER: ParticipantId = ParticipantId::from_raw(1);
pub(crate) const ME: ParticipantId = ParticipantId::from_raw(2);
pub(crate) const BORROWER: ParticipantId = ParticipantId::from_raw(3);
pub(crate) const OUTSIDER: ParticipantId = ParticipantId::from_raw(4);
pub(crate) const NOT_OPEN: &str = "the read_rpc request is not open";

/// The result of [`follower::follow_read_rpc`] without the share of the asset. Tests cannot
/// compare that share.
#[derive(Debug, PartialEq)]
pub(crate) enum Followed {
    Accepted(SignatureRequest),
    Refused(String),
    TimedOut,
}

/// The request is open, the leader supports its chain, and this node holds a share of the
/// leader's asset.
pub(crate) struct Setup {
    pub(crate) chain: TestChain,
    pub(crate) open_requests: OpenReadRpcRequests,
    pub(crate) supporters: watch::Receiver<SupportersByForeignChain>,
    pub(crate) triple_stores: TestTripleStores,
    pub(crate) start: ReadRpcStart,
    _db_dir: TempDir,
}

pub(crate) struct TestTripleStores {
    pub(crate) store: Arc<TripleStorage>,
}

impl FindTripleStore for TestTripleStores {
    fn find_triple_store(&self, _domain_id: DomainId) -> anyhow::Result<DomainTripleStore> {
        Ok(DomainTripleStore {
            store: self.store.clone(),
            reconstruction_threshold: THRESHOLD,
        })
    }
}

impl Setup {
    pub(crate) fn new(outcome: ReadRpcOutcome) -> Self {
        let participants = vec![LEADER, ME, BORROWER];
        let db_dir = tempfile::tempdir().unwrap();
        let store = TripleStorage::new(
            near_time::FakeClock::default().clock(),
            SecretDB::new_for_test(db_dir.path()),
            network::testing::new_test_client(vec![LEADER, ME, BORROWER, OUTSIDER], ME),
            ReconstructionThreshold::new(3),
        )
        .unwrap();
        let paired_triple_id = UniqueId::new(LEADER, 1, 0);
        let mut rng = StdRng::seed_from_u64(42);
        store.add_unowned(
            paired_triple_id,
            test_utils::make_triple(&participants, &mut rng),
        );
        let request = testing::read_rpc_request(1, 1, "0x01");
        let mut chain = TestChain::new();
        let open_requests = OpenReadRpcRequests::new();
        open_requests.notify_new_block(chain.extend(vec![request.clone()], vec![]));
        let (_, supporters) = watch::channel(BTreeMap::from([(
            request.request.chain(),
            participants.iter().copied().collect(),
        )]));
        Self {
            chain,
            open_requests,
            supporters,
            triple_stores: TestTripleStores {
                store: Arc::new(store),
            },
            start: ReadRpcStart {
                id: request.id,
                sender: LEADER,
                participants,
                paired_triple_id,
                outcome,
            },
            _db_dir: db_dir,
        }
    }

    pub(crate) fn indexed_request(&self) -> Arc<ReadRpcRequest> {
        self.open_requests.open_request(self.start.id).unwrap()
    }

    pub(crate) async fn keep_outcome(&self, outcome: Option<NodeOutcome>) {
        if let Some(outcome) = outcome {
            let inspector = FakeInspector::new(Inspection::Finds(outcome));
            let request = self.indexed_request();
            let open_requests = &self.open_requests;
            let _ = inspection::inspect_and_keep_outcome(&inspector, open_requests, &request).await;
        }
    }

    pub(crate) async fn follow(&self, inspector: &FakeInspector) -> Followed {
        let read_rpc_follower = ReadRpcFollower {
            open_requests: &self.open_requests,
            inspector,
            supporters_by_foreign_chain: &self.supporters,
            triple_stores: &self.triple_stores,
        };
        let attempt_timeout = ReadRpcConfig::default().attempt_timeout_sec.get();
        match tokio::time::timeout(
            Duration::from_secs(attempt_timeout),
            follower::follow_read_rpc(&read_rpc_follower, &self.start),
        )
        .await
        {
            Ok(Ok(accepted)) => Followed::Accepted(accepted.sign_request),
            Ok(Err(err)) => Followed::Refused(format!("{err:#}")),
            Err(_) => Followed::TimedOut,
        }
    }

    pub(crate) fn accepted(&self) -> Followed {
        let request = self.indexed_request();
        Followed::Accepted(
            sign_request::build_read_rpc_sign_request(&request, self.start.outcome).unwrap(),
        )
    }

    pub(crate) fn share_kept(&self) -> bool {
        let store = &self.triple_stores.store;
        store.take_unowned(self.start.paired_triple_id).is_ok()
    }

    pub(crate) fn make_final(&mut self) {
        for _ in 0..2 {
            let block = self.chain.extend(vec![], vec![]);
            self.open_requests.notify_new_block(block);
        }
    }
}

pub(crate) fn forget_the_request(setup: &mut Setup) {
    setup.open_requests = OpenReadRpcRequests::new();
}

pub(crate) fn answer_the_request(setup: &mut Setup) {
    let yield_id = setup.indexed_request().yield_id;
    let block = setup.chain.extend(vec![], vec![yield_id]);
    setup.open_requests.notify_new_block(block);
}

pub(crate) fn expire_the_request(setup: &mut Setup) {
    let head = setup.chain.head.clone();
    let height = START_HEIGHT + u64::from(REQUEST_EXPIRATION_BLOCKS);
    let block = setup.chain.add(&head, height, vec![], vec![]);
    setup.open_requests.notify_new_block(block);
}

pub(crate) fn drop_the_sender_from_chain_supporters(setup: &mut Setup) {
    let chain = setup.indexed_request().request.chain();
    let (_, supporters) = watch::channel(BTreeMap::from([(
        chain,
        [ME, BORROWER].into_iter().collect(),
    )]));
    setup.supporters = supporters;
}

pub(crate) fn start_with_an_asset_of_another_owner(setup: &mut Setup) {
    let paired_triple_id = UniqueId::new(BORROWER, 1, 0);
    let mut rng = StdRng::seed_from_u64(43);
    let triple = test_utils::make_triple(&[LEADER, ME, BORROWER], &mut rng);
    setup
        .triple_stores
        .store
        .add_unowned(paired_triple_id, triple);
    setup.start.paired_triple_id = paired_triple_id;
}

pub(crate) fn start_with_more_participants_than_the_threshold(setup: &mut Setup) {
    let participants = vec![LEADER, ME, BORROWER, OUTSIDER];
    let paired_triple_id = UniqueId::new(LEADER, 2, 0);
    let mut rng = StdRng::seed_from_u64(44);
    let triple = test_utils::make_triple(&participants, &mut rng);
    setup
        .triple_stores
        .store
        .add_unowned(paired_triple_id, triple);
    setup.start.paired_triple_id = paired_triple_id;
    setup.start.participants = participants;
}

pub(crate) fn start_with_a_duplicate_participant(setup: &mut Setup) {
    setup.start.participants = vec![LEADER, ME, BORROWER, ME];
}

pub(crate) fn start_with_another_participant(setup: &mut Setup) {
    setup.start.participants = vec![LEADER, ME, OUTSIDER];
}

pub(crate) fn start_with_an_asset_this_node_has_no_share_of(setup: &mut Setup) {
    setup.start.paired_triple_id = UniqueId::new(LEADER, 3, 0);
}
