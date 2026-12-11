# Proactive key refresh

**Status:** Proposed — designed in [#5620](https://github.com/near/mpc/issues/5620), tracked in [#3173](https://github.com/near/mpc/issues/3173), reference implementation in [#5348](https://github.com/near/mpc/pull/5348)\
**Date:** 2026-12-11

## Summary

A key refresh reshares every key onto the same participants and thresholds. The public keys stay
the same, but keyshares leaked from an earlier epoch stop being useful (see
[proactive security](../../crates/threshold-signatures/docs/proactive-security.md)).

Today a refresh needs a governance vote, and nobody votes for one regularly. We add a contract
method that lets a single participant start one, once 30 days have passed since the last
resharing.

```mermaid
flowchart LR
    Running([Running])
    Resharing(["Resharing<br/>same participants and thresholds"])

    Running -- "trigger_key_refresh<br/>one participant, once due" --> Resharing
    Resharing -- "vote_reshared by every node<br/>new keyshares, clock restarts" --> Running
    Resharing -. "vote_cancel_resharing by a threshold<br/>refresh stays due" .-> Running
```

A refresh is **due** when `now >= last_reshared_at + key_refresh_period_seconds`.

## Design

The change is contract-only. A contract cannot schedule its own actions, so it only decides
whether a refresh is due; a participant sends the transaction.

| Addition | Purpose |
| --- | --- |
| `last_reshared_at` | When a resharing of any kind last completed. Readable through the view `last_reshared_timestamp_seconds`. |
| `key_refresh_period_seconds` | Config value, 30 days by default. |
| `trigger_key_refresh()` | Starts the refresh. |

`trigger_key_refresh` fails unless:

- the refresh is due,
- the contract is Running and has at least one key,
- the caller is a participant,
- every participant has a valid attestation, as `vote_new_parameters` requires.

Once triggered, a refresh is an ordinary resharing. Signing continues on the old keyshares until
it completes.

## Decisions

| Decision | Why |
| --- | --- |
| One participant can trigger | A refresh changes neither participants nor thresholds. Abuse is visible on chain, and the participant can be voted out. |
| No cooldown after a cancel | Same reason, as long as the trigger is manual. |
| Store the completion time, not the due time | The due time follows from it and the configured period. |
| Migration sets `last_reshared_at` to the migration time | The deployed contract does not record its last resharing. The first refresh is due one period after the upgrade. |
| A refresh discards precomputed triples | Nodes drop them whenever the epoch changes. |
| Pending `vote_new_parameters` votes survive a resharing that changes nothing | They were cast against parameters that are still current. |
| A refresh invalidates a pending node migration | Its backup belongs to the old epoch and has to be redone. |

## Implementation plan

One PR per step. Steps 2 to 4 are independent of each other; step 5 needs all three.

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
