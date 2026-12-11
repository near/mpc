# Proactive key refresh

**Status:** Proposed — designed in [#5620](https://github.com/near/mpc/issues/5620), tracked in [#3173](https://github.com/near/mpc/issues/3173), reference implementation in [#5348](https://github.com/near/mpc/pull/5348)\
**Date:** 2026-12-11

**30 days after the last resharing, any single participant can start a key refresh with one
transaction. No vote is needed.**

```
        1                                    2         3          4
 ───────●────────────────────────────────────●─────────●──────────●─────▶ time
        │◀───────────── 30 days ────────────▶│         │◀────────▶│
             a trigger here is rejected                 resharing
```

1. The last resharing completes.
2. The refresh is due.
3. Any one participant triggers it.
4. Every node holds new keyshares, and the 30 days start over.

## Why

A key refresh reshares every key onto the same participants and thresholds. The public keys stay
the same, but keyshares leaked earlier stop being useful (see
[proactive security](../../crates/threshold-signatures/docs/proactive-security.md)).

| | Who starts a refresh |
| --- | --- |
| Today | A threshold of participants, by voting. In practice nobody does. |
| With this change | One participant, once it is due. |

## Decisions

**One participant is enough.** A refresh changes neither participants nor thresholds, so there is
nothing to vote on. In return, one participant can force a resharing on everyone once it is due.
That is visible on chain, and a participant who abuses it can be voted out.

**A participant triggers it by hand.** The contract cannot act on its own, so someone has to send
the transaction. In return, a refresh can come late if nobody sends it. Nodes can send it
automatically later.

**No cooldown.** If a refresh is cancelled it stays due, and any participant can trigger it again
right away. We accept that while the trigger is manual, for the same reason as the first decision.

## Good to know

- Signing continues during a refresh.
- A refresh discards the precomputed triples, like any resharing.
- A refresh needs every participant's node. If one is offline it cannot complete, and a threshold
  of participants can cancel it.
- Any completed resharing restarts the 30 days, including one that changes the participants.
- After the contract upgrade, the first refresh is due 30 days later.
- Pending votes for a participant change survive a refresh.
- A node migration that is pending when a refresh completes has to be redone.

## Contract changes

| Addition | Purpose |
| --- | --- |
| `trigger_key_refresh()` | Starts the refresh. Fails unless it is due, the contract is Running with at least one key, the caller is a participant, and every participant has a valid attestation. |
| `last_reshared_at` | When a resharing last completed. Readable through the view `last_reshared_timestamp_seconds`. |
| `key_refresh_period_seconds` | Config value, 30 days by default. |

## Implementation plan

For reviewers of the PR series. One PR per step; steps 2 to 4 are independent of each other, and
step 5 needs all three.

1. This document.
2. Refactor `vote_new_parameters` so the refresh can reuse its attestation check and its
   construction of the Resharing state. No behaviour change.
3. Storage: `last_reshared_at`, its view, `key_refresh_period_seconds`, and the migration.
4. `vote_reshared` clears pending `vote_new_parameters` votes only when participants or
   thresholds changed.
5. `trigger_key_refresh`, with unit tests and the contract README.
6. Sandbox tests.

## Possible follow-ups

- Nodes trigger the refresh automatically.
- A cooldown after a failed or cancelled refresh, which automatic triggering needs.
- Validation of `key_refresh_period_seconds`.
