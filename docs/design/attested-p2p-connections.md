# Attested P2P connections (RA-TLS)

**Status:** Draft\
**Date:** 2026-12-24\
**Purpose:** describe how MPC nodes check each other's TEE attestation on every P2P connection, and
the choices behind it. Tracking issue: [#5160](https://github.com/near/mpc/issues/5160).

## Background

MPC nodes run in Intel TDX confidential VMs (CVMs) managed by dstack. A node proves what it runs
with an
[attestation](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/attestation/src/attestation.rs#L38-L42),
made of:

- a TDX quote, in which a key that Intel certifies signs the CVM's measurements and report data
  that the CVM chooses: a hash of the node's TLS and account public keys;
- the collateral: Intel's signed data for checking the quote;
- the TCB info that dstack reports: the CVM's measurements, event log and app compose.

Nodes submit attestations to the contract, which checks them against allowlists that participants
vote on: OS measurements, launcher compose hashes and node image hashes. This document calls code
that matches all three approved. Nodes outside a CVM, in tests and localnet, submit mock
attestations instead.

Every pair of nodes is connected by two mutually authenticated TLS connections, one per direction:
on each, the dialing node sends MPC messages and the listening node receives them. A node accepts a
peer whose TLS key belongs to a participant
([`verify_peer_identity`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/node/src/p2p.rs#L1017-L1029)),
and never looks at the peer's attestation. So:

- A participant whose attestation expired, or whose image is no longer allowed, keeps taking part
  in MPC computations.
- Whoever holds a participant's TLS private key can act as that participant.
- To keep a stale node out of signing,
  [`verify_tee`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/contract/src/api/attestation.rs#L285-L316)
  makes the contract stop accepting requests from everyone while any participant's attestation is
  invalid. One stale node halts signing until its operator or a governance vote acts
  ([T11](./threat-model-diagram.md#3-threat-to-mitigation-matrix)).

## Goals

- A node exchanges MPC messages only with peers that show, on that connection, that they run
  approved code in a CVM.
- A participant with an invalid attestation can't stop the others from signing, as long as a
  threshold of participants have valid ones.

Out of scope:

- What an excluded node already holds, such as its key shares.
- Telling which machine a CVM runs on ([#1238](https://github.com/near/mpc/issues/1238)), or
  whether its disk was rolled back ([T6](./threat-model-diagram.md#3-threat-to-mitigation-matrix)).
- How nodes submit attestations, and which attestations the contract accepts.

## Attacker model

The attacker controls a participant's machine outside its CVM: host OS, hypervisor and network. It
can run any code outside a CVM, start CVMs with any image, and may hold the participant's TLS
private key, leaked for example by a flawed image. It wants to take part in MPC computations
without running approved code in a CVM. It can't forge TDX quotes, or read or change memory inside
a CVM; if it can, attestation can't help
([T13](./threat-model-diagram.md#t13--rogue-migration-service-with-cvm-confidentiality-break)).
Mutual TLS already keeps network attackers without a TLS key from reading or injecting messages,
though not from dropping them.

## The design in short

**When two nodes connect, each proves to the other that approved code in a CVM is at its end of
that TLS connection, and checks the other's proof against the allowlists in the contract. A node
that fails the check is disconnected, and the other nodes keep signing without it.**

Each time the node process starts, it generates an Ed25519 key pair that it keeps only in memory,
the boot key, and gets one quote whose report data is a hash of its TLS public key and the boot
public key. On each connection, both ends derive the same value from the TLS session's secrets with
an exporter ([RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)). Each end then
sends its evidence: the attestation with that quote, the boot public key, and the boot key's
signature over its role and the exporter value.

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    Note over D,L: At start, each gets a quote over<br/>hash(TLS public key, boot public key)
    D->>L: TLS 1.3 handshake, each side presents its TLS key
    Note over D,L: Each checks that the peer's TLS key is a participant's
    D->>L: Network protocol version handshake
    Note over D,L: Each derives the same exporter value from the TLS session
    par
        D->>L: Attestation, boot public key,<br/>boot key's signature over (dialer, exporter value)
    and
        L->>D: Attestation, boot public key,<br/>boot key's signature over (listener, exporter value)
    end
    Note over D,L: Each verifies the peer's evidence,<br/>using the allowlists in the contract
    D->>L: MPC messages from the dialer
```

The receiver checks the attestation with
[`Attestation::verify_locally`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/mpc-attestation/src/attestation.rs#L396),
expecting report data built from the peer's TLS key and boot public key, then checks the signature.
Only then may the connection replace an earlier one from the same peer, so a stolen TLS key can't
take over the real node's connection. While the connection is up, the receiver re-checks the peer
with
[`VerifiedAttestation::re_verify`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/mpc-attestation/src/attestation.rs#L274)
when an allowlist changes or the evidence expires, and closes the connection if that fails.

A leader already picks a computation's participants only among peers it considers alive, which
requires a connection in both directions, so excluding a peer needs no change to the MPC protocols.
Participants vote to turn enforcement on; from then on the contract pauses requests only while too
few participants have valid attestations to sign, instead of whenever one is invalid, as suggested
on [#4955](https://github.com/near/mpc/pull/4955#issuecomment-6857354855) and
[#1087](https://github.com/near/mpc/issues/1087#issuecomment-6631971044).

## Decisions

**Check a proof made for the connection, not the attestation in the contract.** Looking up the
peer's attestation in the contract would need no protocol change. But that attestation binds only
keys the node keeps on disk, and the node attests them again with every image it runs, so a TLS
key leaked by a flawed image keeps passing after that image is removed. Binding the boot key in that
attestation instead would make every restart wait for a transaction before peers accept the node.
In return, nodes check quotes with their own copy of the quote verifier (`dcap-qvl`), which can
disagree with the TEE verifier contract's copy; a disagreement shows up as rejected peers.

**Sign each connection with a key that never leaves memory.** Only the two ends of a connection can
compute its exporter value, and the boot key exists only in the memory of the code its quote
vouches for, so a valid signature shows that approved code is at the other end of this connection.
This rests on two rules for approved code: it quotes only report data built from its own keys,
which the attestations in the contract already rely on, and it signs with the boot key only its
role and its own connections' exporter values. The report data also gets a new version, so that a
version 1 quote, which binds the account key kept on disk next to the TLS key, can't pass for a
boot key's quote. Quoting each connection's exporter value instead would need no boot key, but
every reconnect would then wait on the host's quote service, and any participant could make a node
generate quotes at will. In return, a node makes one more quote when it starts.

**Send the evidence after the TLS handshake, not in the certificate.** Classic RA-TLS, as in dstack,
puts the quote into the TLS certificate. A quote there can't cover the exporter value, which exists
only after the handshake. The IETF draft
[Intra-handshake (aka Early) Attestation Considered Harmful](https://www.ietf.org/archive/id/draft-intra-handshake-fail-24.html)
also finds evidence carried inside the handshake open to relay attacks, and points to attesting
after it instead. Peers keep identifying each other by the Ed25519 TLS key in the contract. In
return, connecting takes one more round trip, and the exchange needs a new network protocol
version.

**A node in a CVM accepts only TDX evidence.** Nodes outside a CVM send mock evidence and accept it
from each other. A node in a CVM rejects it, although the contract still accepts mock attestations
([#823](https://github.com/near/mpc/issues/823)). Whether a node is in a CVM comes from its launcher
configuration, which the allowlists cover, not from a setting its operator can change. In return,
a network that mixes nodes inside and outside CVMs can't turn enforcement on.

**Reuse the collateral, keep it on disk, and refresh it on open connections.** A node sends the
newest collateral that passed its own check, and keeps it on disk, so it can connect without asking
a collateral server, even after a restart while that server is down. When a node gets newer
collateral, it sends that over the connections it dialed, and each peer checks the node's quote
again with it, for both connections between them, so connections stay open while newer collateral
keeps coming. A receiver accepts any unexpired collateral that passes, as the contract does. In
return, a platform that newer collateral marks out of date keeps passing until its older
collateral expires, at most 30 days after Intel issued it.

## What it costs

- Per connection, each side makes one signature and verifies the peer's evidence.
- About 30 KB of evidence each way, going by the dstack `0.6.8` test attestation.
- Nothing per message, and no gas.
- A closed connection interrupts the computations running on it, as any reconnect does.

## Good to know

- Only participants reach the exchange, since the TLS key check comes first, and the exchange is
  bounded in size and time. A stolen TLS key still lets its holder keep the real node from
  reconnecting, by filling that participant's connection slots with exchanges that stall until
  they time out.
- While enforcement is on, a node that can't get its quote at start, or has no unexpired
  collateral, can't set up connections until it does. If no node has unexpired collateral, for
  example because Intel publishes none in time, signing stops.
- Key generation and resharing wait until every participant they involve is connected
  ([`leader_wait_for_all_connected`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/node/src/network.rs#L280-L287)).
  A participant that fails the check blocks them until it attests again or a vote removes it; the
  resharing that removes it doesn't involve it.
- Nodes can disagree about a peer: briefly, while one has not yet read an allowlist change, or for a
  whole rollout, if two releases verify quotes differently. A leader may then pick a peer that
  another node rejects; that computation fails and is retried.
- A node that rejects a peer tells it why before closing the connection, and both log and count the
  rejection.

## Implementation plan

One PR per step; each step waits for the one before.

1. `mpc-attestation`: report data version 2, the version 1 layout with the hash taken over the TLS
   and boot public keys; the signed message: a fixed label, the signer's role and the exporter
   value; and the evidence with its verification.
2. Node, report-only: the boot key and its quote at start, the collateral kept on disk, and the
   exchange behind a new network protocol version. When both peers speak it, they exchange and
   verify evidence; each node sends newer collateral, or new mock evidence before the old expires,
   over the connections it dialed; and peers check again on allowlist changes, new collateral and
   expiry. Failed checks and connections without evidence are only logged and counted, on both
   sides, with an alert on that count from this release on. Peers on older versions, and mock
   evidence that a node in a CVM receives, are counted apart, outside the alert. The
   [node operator metrics guide](../guide/node-operator-metrics.md) lists the counts. Tests run both
   ends over an in-memory TLS connection, and an e2e test checks that a node sending invalid mock
   evidence is reported.
3. Enforcement, behind a contract config value that participants vote on. While it is set, a failed
   check closes the connection, peers on older protocol versions are refused, and requests pause
   only while too few participants have valid attestations to sign; `verify_tee` and attestation
   submissions both pause and resume by that rule. Turning it on closes open connections that
   haven't passed the check and applies that rule at once; turning it off brings back the pause on
   any invalid attestation. e2e tests check that a node with invalid
   evidence is cut off and that the others keep signing. The docs that describe the pause are
   updated: the threat model (T11),
   [Securing MPC with TEE](./securing-mpc-with-tee/securing-mpc-with-tee.md),
   [TEE lifecycle](./tee-lifecycle.md), the [TDX TCB status guide](../guide/tdx-tcb-status.md), the
   [TDX operator guide](../guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md),
   the [node operator metrics guide](../guide/node-operator-metrics.md) and the
   [attestation verifier contract](./attestation-verifier-contract.md) design. A network votes the
   value on once only node images with this step remain allowed and every count from step 2 stays
   at zero, since a node on an older image ignores the value. It can vote the value off again
   without a release.

## Open question

Should enforcement wait for [#398](https://github.com/near/mpc/issues/398), so that leaders pick
only participants that see each other as connected? Without it, computations that need two peers
that disagree keep failing.

## Possible follow-ups

- Use the same exchange where other CVMs talk to the node, such as the backup service.
