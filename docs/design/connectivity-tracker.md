# Network Connectivity Tracker

## Problem

A threshold computation only succeeds if its participants can exchange messages for as long as it runs.
Today the leader of a computation picks participants among the nodes that it can reach itself, and assumes that those nodes can also reach each other.

Production has shown that this assumption does not hold:

- Connectivity is not uniform. Two nodes can fail to connect to each other while both are well connected to everyone else.
- Connectivity is not symmetric. `A --> B` can be fine while messages on `B --> A` arrive so late that computations time out.

A leader that picks such a pair runs into a timeout, and keeps doing so, because nothing tells it which pair was at fault.

The connectivity tracker gives each node a view of the connections between all nodes of the cluster, so that it can pick participants that are able to complete the computation.

## Goals and non-goals

Goals:

- Answer, for a given set of nodes, whether they can currently run a computation together.
- Keep what we measure separate from how we judge it, so that the judgment can be tuned or replaced without touching the rest.
- Add no new network messages. The tracker works from the height reports that nodes already broadcast.

Non-goals:

- Agreement between nodes. Every node has its own view. Leader selection is best effort and does not require nodes to arrive at the same answer.
- Protection against a node that lies about its own connections. A report only affects the links into the node that sent it, so a lying node can make itself look better or worse, but cannot degrade connections between other nodes.

## Who uses it

### Three questions

Everything the rest of the node needs from the tracker comes down to three questions:

1. **Can these nodes run this computation together?**
2. **Which nodes can lead this request?**
3. **What indexer height has each node reported?**

The first two are judgments. The third is a plain fact, which the tracker passes on because it receives the heights anyway.

### The consumers

| Consumer | What it does | Question | When it asks |
|---|---|---|---|
| Participant selection | Before a node leads a computation that needs no stored asset, it picks the other participants at random. Used by triple generation, presignature generation, EdDSA signing, CKD and robust ECDSA signing. Today: `select_random_active_participants_including_me`. | 1 | once per computation |
| Asset store (`DoubleQueue`) | Stores the triples and presignatures this node owns. Each asset is bound to the participants that generated it, so it can only be used while those participants can compute together. The store hands out usable assets and discards unusable ones. | 1 | at most once a second, cached in between |
| Request scheduler (`PendingRequests`) | Holds the requests seen on chain and decides, for each one, whether this node should attempt it now. It orders the nodes that could lead the request and waits its turn. To do so it needs to know which nodes are able to lead at all. | 2, 3 | once per pass; a pass runs on every block, or after a second |
| Height broadcast task | Broadcasts our own indexer height once a second, together with the latest height of every peer we are bidirectionally connected to. | 3 | once a second |

`DoubleQueue` and `PendingRequests` are often called the asset queue and the request queue. Neither is a plain queue: both make decisions that depend on which nodes are reachable.

### What a computation needs

A computation needs connections to hold for a certain time and between certain pairs of participants.

```rust
pub struct Computation {
    pub topology: Topology,
    pub duration: ComputationDuration,
}

pub enum Topology {
    /// Every participant exchanges messages with every other participant.
    Mesh,
    /// Followers only exchange messages with the leader.
    Star,
}

/// How long the connections have to hold. To be refined.
pub enum ComputationDuration {
    /// The connection only has to be established.
    Any,
    /// About 5 seconds.
    Seconds,
    /// About 30 seconds.
    HalfMinute,
}
```

| Computation | Topology | Duration |
|---|---|---|
| Triple generation | `Mesh` | `HalfMinute` |
| Presignature generation | `Mesh` | `Seconds` |
| Robust ECDSA signing | `Mesh` | `Seconds` |
| ECDSA signing with a presignature | `Star` | `Seconds` |
| EdDSA signing | `Star` | `Seconds` |
| CKD | `Star` | `Seconds` |

The star-shaped protocols only send messages between the leader and each follower.
The node does not take advantage of that yet: followers wait for a connection to every other participant before they start (#5384).
Until that is fixed, every caller has to ask for `Mesh`, see [Rollout](#rollout).

## Architecture

The tracker has three parts, and each does one thing:

- **Observations** store what we measured. They can be updated and nothing else. They hold no thresholds and make no judgments.
- **Derivations** are pure functions that turn the observations into answers. All thresholds and all dependence on the current time live here.
- **The tracker task** connects the two. It records incoming reports, derives the view once per interval, and publishes it when it has changed.

```mermaid
flowchart LR
    receive["network receive loop"]
    own["height broadcast task"]

    subgraph tracker["ConnectivityTracker"]
        observations["Observations<br/>(facts)"]
        derive["derive_cluster_view<br/>(pure)"]
        observations --> derive
    end

    selection["participant selection"]
    assets["asset store"]
    scheduler["request scheduler"]
    broadcast["height broadcast task"]

    receive -- "IndexerHeightReport" --> observations
    own -- "IndexerHeightReport" --> observations
    derive -- "ClusterView" --> selection
    derive -- "ClusterView" --> assets
    derive -- "ClusterView" --> scheduler
    observations -- "IndexerHeights" --> scheduler
    observations -- "IndexerHeights" --> broadcast
```

Deriving the whole view again on every interval is affordable.
A cluster of ten nodes has 45 connections, and no consumer asks more often than about once a second.
In return, there is no change tracking between the parts: no part has to report to another one whether an update changed anything.

## Interface

### Input

The tracker consumes the height reports that nodes already exchange (`ConnectedPeersInfo` on the wire).

```rust
pub struct IndexerHeightReport {
    pub reporter: NodeId,
    /// The reporter's own height under its own key, and the latest height it received from each
    /// node it is bidirectionally connected to.
    pub indexer_heights: BTreeMap<NodeId, ReportedIndexerHeight>,
}

pub enum ReportedIndexerHeight {
    Unknown,
    Known(BlockHeight),
}
```

There are two senders. The network receive loop forwards the reports of our peers.
The height broadcast task forwards the report it broadcasts about ourselves, which is how the tracker learns about our own height and links.

`NodeId` identifies a node. It is not the same as a participant, as one participant may run two nodes during a migration.

The rest of the node identifies its peers by `ParticipantId`, on the wire as well as in the consumers, and this design does not require that to change.
The first implementation may represent `NodeId` by `ParticipantId`. The tracker only needs an identifier it can compare and order, so moving to a real node identity later, such as the TLS key, does not affect the design.

### Output

```rust
pub struct ConnectivityTrackerHandle {
    pub reports: mpsc::Sender<IndexerHeightReport>,
    /// Updated with every report.
    pub heights: watch::Receiver<IndexerHeights>,
    /// Updated when a judgment changes.
    pub view: watch::Receiver<Arc<ClusterView>>,
}

/// The height each node last reported to us about itself.
pub struct IndexerHeights {
    heights: BTreeMap<NodeId, ReportedIndexerHeight>,
}

/// Which nodes and connections can currently be used.
#[derive(PartialEq, Eq)]
pub struct ClusterView {
    /// Nodes whose indexer has not fallen behind ours. Always contains ourselves.
    alive: BTreeSet<NodeId>,
    /// For each duration, the pairs of nodes whose connection is not expected to hold that long.
    /// In a healthy cluster these sets are empty.
    unusable_connections: BTreeMap<ComputationDuration, BTreeSet<NodePair>>,
}

/// Two distinct nodes, in no particular order. Identifies the connection between them.
pub struct NodePair { .. }
```

The two outputs are separate because they change at different rates.
Heights change several times a second and have to be passed on at once, since our peers measure their links to us by the heights we broadcast.
The view changes rarely. Keeping the heights out of it means that a consumer holding a view can tell cheaply whether anything has changed, which the asset store relies on.

Both are `watch` channels, so a consumer can read the latest value whenever it needs it, without waiting. No consumer has to subscribe to changes.

### Questions on the view

```rust
impl ClusterView {
    /// Whether `participants`, which include `leader`, can run `computation` now.
    pub fn can_run(
        &self,
        computation: Computation,
        leader: NodeId,
        participants: &[NodeId],
    ) -> bool;

    /// Picks `participant_count` nodes from `candidates` at random, `leader` among them, that
    /// can run `computation` now.
    pub fn select_participants(
        &self,
        computation: Computation,
        leader: NodeId,
        participant_count: usize,
        candidates: &BTreeSet<NodeId>,
        rng: &mut impl Rng,
    ) -> Result<Vec<NodeId>, SelectParticipantsError>;
}

pub enum SelectParticipantsError {
    LeaderNotACandidate,
    NoSuchParticipants,
    /// The search for a mesh was stopped after `MAX_SEARCH_STEPS`.
    SearchGivenUp,
}
```

A computation can run if every participant is alive, and no connection that is unusable for the duration lies between two of its participants. For a star, only the connections of the leader count.

```rust
fn can_run(&self, computation, leader, participants) -> bool {
    let blocks = |pair: &NodePair| {
        pair.both_in(participants)
            && match computation.topology {
                Topology::Mesh => true,
                Topology::Star => pair.contains(leader),
            }
    };
    participants.all(|node| self.alive.contains(node))
        && !self.unusable_connections[computation.duration].any(blocks)
}
```

The check goes over the unusable connections, of which a healthy cluster has none, and not over the pairs of participants.

`select_participants` depends on the topology:

- `Star`: choose `participant_count - 1` nodes at random among the alive candidates that have a usable connection to the leader.
- `Mesh`: start from the leader and add candidates in random order, keeping a candidate only if it has a usable connection to every node chosen so far. If the candidates run out, backtrack. The number of steps is capped, because the search is exponential in the worst case. In a healthy cluster the first attempt succeeds.

Leader eligibility also needs the heights, so it is a function of both outputs:

```rust
/// The nodes that could lead a request needing `requirement`.
pub fn eligible_leaders(
    view: &ClusterView,
    heights: &IndexerHeights,
    requirement: &LeaderRequirement,
) -> BTreeSet<NodeId>;

pub struct LeaderRequirement {
    pub computation: Computation,
    pub participant_count: usize,
    /// The nodes that may take part. For a foreign chain request, only the nodes that support
    /// that chain.
    pub candidates: BTreeSet<NodeId>,
}
```

A node is an eligible leader if all of these hold:

- it is an alive candidate;
- its height is at most `STALE_PARTICIPANT_THRESHOLD` blocks behind the height that a majority of the alive nodes has reached, as today;
- there are `participant_count` alive candidates, including itself, that it could lead through `computation`. For `Star`, that is a count of its usable connections. For `Mesh`, it is the same search as in `select_participants`.

## Data model

The observations are the only state of the tracker.

```rust
pub struct Observations {
    me: NodeId,
    /// The latest report of each node, and when we received it.
    latest_reports: BTreeMap<NodeId, ReceivedReport>,
    /// What we measured on each directed link `from --> to`.
    links: BTreeMap<Link, LinkHistory>,
}

struct ReceivedReport {
    report: IndexerHeightReport,
    received_at: Instant,
}

/// One direction between two distinct nodes.
pub struct Link {
    from: NodeId,
    to: NodeId,
}

pub struct LinkHistory {
    /// The most recent lags, oldest first. At most `MAX_LAG_SAMPLES`.
    lag_samples: VecDeque<BlockCount>,
    /// How long each of the last finished up periods lasted. At most `MAX_UP_PERIODS`.
    finished_up_periods: VecDeque<Duration>,
    /// `None` while the link is down.
    up_since: Option<Instant>,
}
```

The reports form a matrix: the row of reporter `B` holds the height that `B` knows for every node.
The diagonal holds what each node says about itself, which is `IndexerHeights`.
An off-diagonal entry tells us how much of `A`'s progress has reached `B`, which is a measurement of the link `A --> B`.

Updating is the only operation, and it returns nothing:

```rust
impl Observations {
    /// The set of nodes is fixed. Reports from or about other nodes are ignored.
    pub fn new(me: NodeId, nodes: &BTreeSet<NodeId>) -> Self;

    pub fn record(&mut self, report: IndexerHeightReport, received_at: Instant) {
        for every other node `from`:
            let sample = sample `from --> report.reporter`;
            self.links[from --> report.reporter].record(sample, received_at);
        self.latest_reports[report.reporter] = ReceivedReport { report, received_at };
    }

    pub fn indexer_heights(&self) -> IndexerHeights;
}
```

A report from `B` yields one sample for every link into `B`:

| `B`'s report | Sample for `A --> B` | Effect on the link history |
|---|---|---|
| does not list `A` | down | ends the running up period, clears the lag samples |
| lists `A`, both heights known | up, with lag = height `A` reported to us − height `B` lists for `A` | starts an up period if none is running, appends the lag |
| lists `A`, a height is unknown | up, no lag | starts an up period if none is running |

A sample is a measurement, not a judgment. Whether a lag is too high, or a link too unstable, is decided when the view is derived.

The state is bounded: with `n` nodes there are `n * (n - 1)` links, each holding at most `MAX_LAG_SAMPLES + MAX_UP_PERIODS` entries.

## Deriving the view

```rust
pub fn derive_cluster_view(observations: &Observations, now: Instant) -> ClusterView {
    ClusterView {
        alive: alive_nodes(observations),
        unusable_connections: every ComputationDuration `duration` mapped to
            unusable_connections(observations, duration, now),
    }
}

/// Ourselves, and every node whose reported height is at most `MAX_INDEXER_HEIGHT_DIFF` blocks
/// behind ours. A node that is further behind has not seen the requests we would ask it to
/// work on.
fn alive_nodes(observations: &Observations) -> BTreeSet<NodeId>;

/// The pairs of nodes whose connection is not expected to hold for `duration`.
fn unusable_connections(
    observations: &Observations,
    duration: ComputationDuration,
    now: Instant,
) -> BTreeSet<NodePair>;
```

`unusable_connections` is the estimator: the one place that decides whether a connection is good enough.
The rest of the design only depends on its signature.
How it decides is described in [Connectivity Tracker: Link Quality](./connectivity-tracker-link-quality.md).

Being unreachable is not part of `alive`. If we cannot reach a node, our connection to it is in `unusable_connections`, which keeps it out of every computation we lead.

### The tracker task

```rust
struct ConnectivityTracker {
    clock: Clock,
    observations: Observations,
    reports: mpsc::Receiver<IndexerHeightReport>,
    heights: watch::Sender<IndexerHeights>,
    view: watch::Sender<Arc<ClusterView>>,
}

impl ConnectivityTracker {
    pub fn new(clock: Clock, me: NodeId, nodes: &BTreeSet<NodeId>) -> (Self, ConnectivityTrackerHandle);

    /// Runs until cancelled, or until every sender of reports is gone.
    pub async fn run(mut self, cancellation_token: CancellationToken) {
        loop {
            select! {
                _ = cancellation_token.cancelled() => return,
                report = self.reports.recv() => {
                    let Some(report) = report else { return };
                    self.observations.record(report, self.clock.now());
                    self.heights.send_replace(self.observations.indexer_heights());
                }
                _ = sleep(DERIVE_INTERVAL) => {
                    let view = derive_cluster_view(&self.observations, self.clock.now());
                    self.view.send_if_modified(|current| replace `current` if `view` differs);
                }
            }
        }
    }
}
```

The view is derived on an interval and not on every report, because some judgments change as time passes without any report arriving: a link that came up a moment ago becomes more trustworthy the longer it stays up.

A change in the cluster therefore reaches the consumers after at most `DERIVE_INTERVAL` (proposed: one second), in addition to the time it takes for the reports to arrive.

## How the consumers use it

- **Participant selection** reads the current view and calls `select_participants`, with itself as the leader.
- **The asset store** already refreshes a condition value at most once a second and resets its bookkeeping when the value changes. That value becomes the `Arc<ClusterView>`, and the condition becomes `can_run` with the participants of the asset. Triples are checked against presignature generation, presignatures against signing.
- **The request scheduler** already computes the eligible leaders once per pass, in `eligible_leaders_and_heights`. That computation becomes a call to `eligible_leaders`. There is no separate task that publishes eligible leaders.
- **The height broadcast task** reads `heights` for the peers it is connected to, and sends its own report to the tracker.

## Replacing or comparing estimators

Because the estimator is a pure function of the observations, another one can be put in its place without changing the tracker, the view or the consumers.

Two estimators can also be compared on live data. The tracker task calls both on the same observations, publishes the view of the active one, and exports the number of connections on which they disagree as a metric.

An estimator that needs a measurement we do not collect yet, such as a round trip time from a ping, requires a new report type and a new field in `LinkHistory`. The interface towards the consumers stays the same.

## Observability

- The tracker task exports the number of unusable connections per duration, and the number of alive nodes, each time it derives the view.
- The observations are exposed on the debug endpoint. They are the measurements a judgment was made from, so a surprising judgment can be explained after the fact.

## Rollout

1. Raise the minimum supported network protocol version, so that every peer sends height reports that list its peers. Older versions only send their own height.
2. Introduce the tracker and move the consumers over, with every computation using `Mesh`.
3. Fix #5384, so that followers of a star-shaped computation only depend on their connection to the leader.
4. Switch the star-shaped computations to `Star`.

Step 2 already removes the timeouts described under [Problem](#problem). Step 4 lets signing continue in situations where no mesh of the required size exists.

## Open questions

- The values of `DERIVE_INTERVAL`, `MAX_LAG_SAMPLES`, `MAX_UP_PERIODS` and `MAX_SEARCH_STEPS`.
- A node that stops reporting is only noticed once its height falls behind ours, which depends on the chain making progress. `received_at` allows a rule that does not, such as treating a node without a recent report as not alive.
- `ClusterView` changes whenever any duration's set changes, so the presignature store also resets its bookkeeping on a change that only concerns `HalfMinute`. This is expected to be rare. If it is not, the store can compare only the part of the view it uses.
