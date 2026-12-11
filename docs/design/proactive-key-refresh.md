# Proactive key refresh

**Status:** Proposed — tracked in [#3173](https://github.com/near/mpc/issues/3173), reference implementation in [#5348](https://github.com/near/mpc/pull/5348)\
**Date:** 2026-12-11

## Background

A key refresh is a resharing onto the unchanged participant set and thresholds. The public keys
stay the same, but every node gets new keyshares, so shares leaked from an earlier epoch stop
being useful (see [proactive security](../../crates/threshold-signatures/docs/proactive-security.md)).

Today a refresh only happens when participants vote for one with `vote_new_parameters`, and
nobody does so regularly.

## Goal

Make sure a key refresh can happen at least once per period (30 days by default) without a
governance vote.

Out of scope, as possible follow-ups:

- Nodes triggering the refresh automatically.
- A cooldown after a failed or cancelled refresh.

## Design

The change is contract-only. A contract cannot schedule its own actions, so someone has to send
a transaction; the contract only decides whether a refresh is due.

- The contract stores `last_reshared_at`, the time the last resharing of any kind completed. It
  is exposed through the view `last_reshared_timestamp_seconds`.
- A new config value `key_refresh_period_seconds` (default 30 days) is changed like any other
  config value, through a contract update vote.
- A new method `trigger_key_refresh` moves the contract from Running to Resharing, onto the
  current participants and thresholds. It succeeds only if all of the following hold:
  - `key_refresh_period_seconds` have passed since `last_reshared_at`;
  - the contract is Running and has at least one key;
  - the caller is a participant;
  - every participant has a valid attestation, the same check `vote_new_parameters` makes.
- From there on the refresh is an ordinary resharing. Nodes complete it with `vote_reshared`,
  participants can cancel it with `vote_cancel_resharing`, and signing continues on the old
  keyshares until it completes.

## Decisions

- **One participant is enough to trigger.** A refresh changes neither participants nor
  thresholds, and the period limits how often it can happen. A participant abusing the trigger is
  visible on chain and can be voted out.
- **No cooldown.** A cancelled refresh stays due, so any participant can trigger it again right
  away. This is acceptable while the trigger is manual, for the same reason as above. It has to
  be revisited before nodes trigger automatically.
- **We store when the last resharing completed, not when the next refresh is due.** The due time
  is derived from it and the configured period.
- **On migration, `last_reshared_at` is the migration time.** The deployed contract does not
  record its last resharing, so the first refresh is due one period after the upgrade.
- **A refresh discards precomputed triples,** like any other resharing, because nodes drop them
  when the epoch changes.
- **Pending `vote_new_parameters` votes survive a resharing that changes nothing.** They were
  cast against parameters that are still current. A resharing that changes participants or any
  threshold clears them, as before.
- **A refresh invalidates a pending node migration.** The epoch changes, so a migration that is
  still pending when the refresh completes has to be redone with a fresh backup.

## Implementation plan

Each step is its own PR. Steps 2 to 4 are independent of each other; step 5 needs all three.

1. This document.
2. Refactor `vote_new_parameters`: extract the attestation check and the construction of the
   Resharing state, so that the refresh can reuse both. No behaviour change.
3. Storage: add `last_reshared_at`, its view, and `key_refresh_period_seconds`, with the
   migration from the deployed contract.
4. `vote_reshared` clears pending `vote_new_parameters` votes only when the resharing changed
   participants or thresholds.
5. `trigger_key_refresh`, with unit tests and the contract README.
6. Sandbox tests for the refresh.
