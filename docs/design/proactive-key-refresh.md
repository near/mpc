# Proactive key refresh

**Date:** 2026-12-11\
**Purpose:** describe how the first version of proactive key refresh works, and the choices
behind it.

## Background

A key refresh reshares every key onto the same participants and thresholds. The public keys stay
the same, but keyshares leaked earlier stop being useful (see
[proactive security](../../crates/threshold-signatures/docs/proactive-security.md)).

Today the only way to refresh is a governance vote that participants coordinate by hand, and we
have no routine for doing so.

## The design in short

**We add a shortcut: once 30 days have passed since the last resharing, any single participant
can start a key refresh with one transaction, without a vote.**

Nothing we can do today goes away. Participants can still vote for a resharing at any time, for
example in an emergency. The 30 days only apply to the shortcut, so that one participant alone
cannot force resharings more often than that.

The contract keeps track of when the last resharing completed. The timeline shows one cycle:

```
        1                                    2         3          4
 ───────●────────────────────────────────────●─────────●──────────●─────▶ time
        │◀───────────── 30 days ────────────▶│         │◀────────▶│
          only a vote can start a resharing             resharing
```

1. The last resharing completes.
2. The refresh is due.
3. Any one participant triggers it, without a vote.
4. Every node holds new keyshares, and the 30 days start over.

## Decisions

**One participant is enough.** A refresh changes neither participants nor thresholds, so there is
nothing to vote on. In return, one participant can force a resharing on everyone once it is due.
That is visible on chain, and a participant who abuses it can be voted out.

**A participant triggers it by hand.** The contract cannot act on its own, so someone has to send
the transaction. In return, a refresh can come late if nobody sends it. Nodes can send it
automatically later.

**No cooldown.** If a refresh is cancelled it stays due, and any participant can trigger it again
right away. We accept that while the trigger is manual, for the same reason as the first decision.

## What a refresh costs

A refresh is an ordinary resharing, and a resharing is not free. With this change it happens
every month, so here is what the network goes through each time:

- **Nodes restart their MPC work twice,** once when the resharing starts and once when it
  completes. Each time, a node drops its running protocols and its connections to the other
  nodes, then starts over. Requests in flight are interrupted, but failover picks them up again,
  so we don't expect to lose any.
- **Signing keeps working in between,** on the old keyshares.
- **Precomputed triples are thrown away** when the refresh completes. Signing capacity is lower
  until the nodes have generated new ones.
- **Every participant's node has to take part.** If one is offline the refresh cannot complete,
  and the contract stays in Resharing until a threshold of participants cancels it.
- **Some contract methods are unavailable meanwhile.** Node migration, `update_participant_url`
  and `verify_tee` only work while the contract is Running.

## Good to know

- Any completed resharing restarts the 30 days, including one that changes the participants.
- When we first roll this out, the contract doesn't know when the last resharing was, so the 30
  days start at that upgrade. Later contract upgrades leave the clock alone.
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
7. An e2e test: real nodes complete a refresh and still sign afterwards.

## Possible follow-ups

- Nodes trigger the refresh automatically.
- A cooldown after a failed or cancelled refresh, which automatic triggering needs.
- Validation of `key_refresh_period_seconds`.

## Links

- Tracking issue: [#3173](https://github.com/near/mpc/issues/3173)
- Reference implementation: [#5348](https://github.com/near/mpc/pull/5348)
