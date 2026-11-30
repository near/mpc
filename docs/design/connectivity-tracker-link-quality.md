# Connectivity Tracker: Link Quality

This document describes the estimator of the [Network Connectivity Tracker](./connectivity-tracker.md): the function that decides which connections are good enough for a computation.

```rust
/// The pairs of nodes whose connection is not expected to hold for `duration`.
fn unusable_connections(
    observations: &Observations,
    duration: ComputationDuration,
    now: Instant,
) -> BTreeSet<UndirectedEdge>;
```

It is kept apart from the main design because it is the part most likely to change. Nothing outside this function depends on how it decides.

## Input

For every directed link `A --> B`, the observations hold a `LinkHistory`:

- `lag_samples`: the most recent lags, in blocks. A lag is the height `A` reported to us, minus the height `B` lists for `A`. It is zero if `B` lists a higher height.
- `finished_up_periods`: how long each of the last finished up periods lasted. Every one of them ended in a disconnect.
- `up_since`: when the running up period started, or nothing if the link is down.

A link is down from the moment `B`'s report stops listing `A`, which `B` does when it is not bidirectionally connected to `A`.

## Decision

A connection `A <--> B` is judged from its two links. It is unusable for a duration if any of the following rules says so.

| Rule | `Any` | `Seconds` | `HalfMinute` |
|---|---|---|---|
| 1. A link is down, or has never been observed | unusable | unusable | unusable |
| 2. The round trip lag is above `MAX_ROUND_TRIP_LAG` | unusable | unusable | unusable |
| 3. The round trip lag is above `AT_RISK_ROUND_TRIP_LAG` | | | unusable |
| 4. A link is unlikely to stay up for the duration | | 5 seconds | 30 seconds |

### Round trip lag

The lag of a link is the mean of its lag samples, or zero if it has none.
The round trip lag of a connection is the sum of the lags of its two links.

A high round trip lag means that messages take long in at least one direction. Above `MAX_ROUND_TRIP_LAG` the connection is treated as if it were broken. Above `AT_RISK_ROUND_TRIP_LAG` it may be about to break, which rules it out for long computations.

### Chance to stay up

The time until the next disconnect of a link is assumed to be exponentially distributed:

```
disconnects       = number of finished up periods, without the shortest one
up time           = length of those finished up periods + (now - up_since)
disconnect rate   = disconnects / up time
chance to stay up = exp(-disconnect rate * length)
```

A link is likely to stay up if the chance is at least `REQUIRED_CHANCE_TO_STAY_UP` (0.8). Both links of a connection have to pass.

The shortest finished up period is left out, which makes one disconnect free. When the protocol state changes, a link may come up with a peer that is still in the previous state, and drop again as soon as that peer follows.

A link that was never seen to disconnect has a rate of zero and passes at once.

## Constants

| Constant | Value |
|---|---|
| `MAX_ROUND_TRIP_LAG` | tbd |
| `AT_RISK_ROUND_TRIP_LAG` | tbd |
| `REQUIRED_CHANCE_TO_STAY_UP` | 0.8 |
| Length checked for `Seconds` | 5 seconds |
| Length checked for `HalfMinute` | 30 seconds |

## Origin

The measurement and the decision rules are taken from #5269 without change, where a prototype was tested on a cluster of ten nodes. With three impaired links into one node, it raised the rate of successful triple batches from about 3 to about 97 per minute when those links were broken or delayed by ten seconds. A delay of three seconds was not detected.

## Open questions

- **The lag is measured by a third node.** We compare what `A` told us with what `B` told us, so the lag of `A --> B` also contains the delay of `B --> us` and, with opposite sign, that of `A --> us`. The two cancel out in the round trip lag, unless one of the lags was cut off at zero. A slow link from `A` to us can then make the connection `A <--> B` look worse than it is.
- **Resolution.** Heights are broadcast once a second and a block takes about 0.6 seconds, so delays of a few seconds are at the edge of what the lag can show. This may be why the three second delay was not detected.
- **The exponential model.** It assumes that disconnects are independent of how long a link has been up, and estimates the rate from a few periods. A simpler rule, such as a minimum up time and a maximum number of recent disconnects, may do equally well and is easier to reason about.
